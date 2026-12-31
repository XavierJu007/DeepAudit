"""Tests for CI/CD webhooks, PR review comments, cron scheduler, and automation API."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.endpoints import automation
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import AgentTask
from app.models.automation import ProjectSchedule, ProjectWebhook
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.services.schedule_service import (
    compute_next_run,
    tick_due_schedules,
    validate_cron_expr,
)
from app.services.webhook_service import (
    ParsedPREvent,
    maybe_post_pr_review_comments,
    parse_pr_webhook_payload,
    post_pr_review_comments,
    verify_github_signature,
    verify_gitlab_token,
)


def _gh_sig(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def _github_pr_payload(
    *,
    action: str = "opened",
    pr_number: int = 42,
    base_ref: str = "main",
    branch: str = "feat/auth-fix",
    head_sha: str = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
    repo_full_name: str = "org/repo",
    repo_url: str = "https://github.com/org/repo",
) -> dict:
    return {
        "action": action,
        "pull_request": {
            "number": pr_number,
            "base": {"ref": base_ref},
            "head": {"ref": branch, "sha": head_sha},
        },
        "repository": {"full_name": repo_full_name, "html_url": repo_url},
    }


def _gitlab_mr_payload(
    *,
    action: str = "open",
    iid: int = 7,
    target_branch: str = "develop",
    source_branch: str = "fix/sql",
    head_sha: str = "deadbeef1234567890abcdef1234567890abcdef",
    path_with_namespace: str = "group/sub/repo",
    web_url: str = "https://gitlab.com/group/sub/repo",
) -> dict:
    return {
        "object_attributes": {
            "action": action,
            "iid": iid,
            "target_branch": target_branch,
            "source_branch": source_branch,
            "last_commit": {"id": head_sha},
        },
        "project": {
            "path_with_namespace": path_with_namespace,
            "web_url": web_url,
        },
    }


# ---------------------------------------------------------------------------
# Unit tests: signature verification & payload parsing
# ---------------------------------------------------------------------------


def test_verify_github_signature():
    body = b'{"hello":"world"}'
    secret = "whsec_super_secret_value"
    valid_sig = _gh_sig(secret, body)

    assert verify_github_signature(secret, body, valid_sig) is True
    assert verify_github_signature(secret, body + b" ", valid_sig) is False
    assert verify_github_signature("other_secret_value", body, valid_sig) is False
    assert verify_github_signature("", body, valid_sig) is False
    assert verify_github_signature(secret, body, None) is False
    assert verify_github_signature(secret, body, "") is False
    assert verify_github_signature(secret, body, valid_sig.replace("sha256=", "sha1=")) is False
    assert verify_github_signature(secret, body, "sha256=not-hex") is False
    assert verify_github_signature(secret, body, "sha256=café") is False


def test_verify_gitlab_token():
    secret = "gl_hook_token_123456"
    assert verify_gitlab_token(secret, secret) is True
    assert verify_gitlab_token(secret, secret + "x") is False
    assert verify_gitlab_token("", secret) is False
    assert verify_gitlab_token(secret, "") is False
    assert verify_gitlab_token(secret, None) is False
    assert verify_gitlab_token(secret, "非ASCII") is False


def test_parse_pr_webhook_payload_github_and_gitlab():
    for action in ("opened", "synchronize", "reopened"):
        parsed = parse_pr_webhook_payload(
            "github", "pull_request", _github_pr_payload(action=action)
        )
        assert parsed is not None
        assert parsed.provider == "github"
        assert parsed.pr_number == 42
        assert parsed.base_ref == "main"
        assert parsed.branch == "feat/auth-fix"
        assert parsed.repo_full_name == "org/repo"
        assert parsed.repo_url == "https://github.com/org/repo"

    assert (
        parse_pr_webhook_payload("github", "pull_request", _github_pr_payload(action="closed"))
        is None
    )
    assert parse_pr_webhook_payload("github", "ping", {"zen": "hi"}) is None
    bad_num = _github_pr_payload()
    bad_num["pull_request"]["number"] = True
    assert parse_pr_webhook_payload("github", "pull_request", bad_num) is None

    for action in ("open", "update", "reopen"):
        parsed = parse_pr_webhook_payload(
            "gitlab", "Merge Request Hook", _gitlab_mr_payload(action=action)
        )
        assert parsed is not None
        assert parsed.provider == "gitlab"
        assert parsed.pr_number == 7
        assert parsed.base_ref == "develop"
        assert parsed.branch == "fix/sql"
        assert parsed.head_sha == "deadbeef1234567890abcdef1234567890abcdef"
        assert parsed.repo_full_name == "group/sub/repo"
        assert parsed.repo_url == "https://gitlab.com/group/sub/repo"

    assert (
        parse_pr_webhook_payload("gitlab", "Merge Request Hook", _gitlab_mr_payload(action="close"))
        is None
    )
    assert parse_pr_webhook_payload("gitlab", "Push Hook", _gitlab_mr_payload()) is None


# ---------------------------------------------------------------------------
# Unit tests: PR review comments & SSRF safety
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_auto_comment_disabled_by_default_prevents_http():
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(201, json={})

    pr_event = ParsedPREvent(
        provider="github",
        action="opened",
        pr_number=1,
        base_ref="main",
        head_sha="a" * 40,
        branch="fix",
        repo_full_name="org/repo",
        repo_url="https://github.com/org/repo",
    )
    webhook = ProjectWebhook(
        id=str(uuid4()),
        project_id=str(uuid4()),
        provider="github",
        name="Default off",
        encrypted_secret="enc",
        encrypted_pr_token=None,
    )
    # ORM default/explicit False must block PR posting.
    webhook.auto_comment_pr = False
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await maybe_post_pr_review_comments(
            webhook, pr_event, [{"title": "XSS", "severity": "high"}], http_client=client
        )
    assert result == {"posted": False, "reason": "auto_comment_disabled"}
    assert called is False


@pytest.mark.asyncio
async def test_post_pr_review_comments_ssrf_safe_and_redacts_secrets():
    captured: list[tuple[str, dict]] = []
    secret_token = "ghp_superSecretTokenValue987654"
    leaked_key = "sk-proj-leakedSecretKey1234567890"

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append((str(request.url), json.loads(request.content.decode("utf-8"))))
        return httpx.Response(200, json={"id": 100})

    # Poisoned repo_url host MUST NEVER be contacted.
    gh_event = ParsedPREvent(
        provider="github",
        action="opened",
        pr_number=42,
        base_ref="main",
        head_sha="a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
        branch="feat/fix",
        repo_full_name="org/repo",
        repo_url="https://evil.internal:9999/org/repo",
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await post_pr_review_comments(
            "github",
            gh_event,
            secret_token,
            [
                {
                    "severity": "high",
                    "title": f"Leak {leaked_key}",
                    "description": f"Token leaked: {secret_token}",
                    "file_path": "app/auth.py",
                    "line_start": 12,
                    "suggestion": "Remove secret",
                }
            ],
            summary_text=f"Summary with {secret_token}",
            http_client=client,
        )
    assert res["posted"] is True
    assert res["inline_comments_count"] == 1
    assert len(captured) == 1
    url, body = captured[0]
    assert url == "https://api.github.com/repos/org/repo/pulls/42/reviews"
    serialized = json.dumps(body)
    assert secret_token not in serialized
    assert leaked_key not in serialized
    assert "[REDACTED]" in serialized

    # Missing repo_full_name + arbitrary host must raise ValueError.
    bad_event = ParsedPREvent(
        provider="github",
        action="opened",
        pr_number=1,
        base_ref="main",
        head_sha="a" * 40,
        branch="fix",
        repo_full_name=None,
        repo_url="https://evil.internal/org/repo",
    )
    with pytest.raises(ValueError):
        await post_pr_review_comments("github", bad_event, secret_token, [])

    # Path traversal in repo_full_name must raise ValueError.
    trav_event = ParsedPREvent(
        provider="github",
        action="opened",
        pr_number=1,
        base_ref="main",
        head_sha="a" * 40,
        branch="fix",
        repo_full_name="org/../evil",
        repo_url=None,
    )
    with pytest.raises(ValueError):
        await post_pr_review_comments("github", trav_event, secret_token, [])

    # GitLab uses configured GITLAB_ORIGIN and ignores poisoned repo_url host.
    gl_event = ParsedPREvent(
        provider="gitlab",
        action="open",
        pr_number=7,
        base_ref="main",
        head_sha="b" * 40,
        branch="fix",
        repo_full_name="group/sub/repo",
        repo_url="https://evil.internal/group/sub/repo",
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        gl_res = await post_pr_review_comments(
            "gitlab",
            gl_event,
            "glpat-verySecretGitLabToken1234",
            [{"severity": "medium", "title": "SQLi", "file_path": "db.py", "line_start": 9}],
            http_client=client,
        )
    assert gl_res["posted"] is True
    gl_url, gl_body = captured[-1]
    assert gl_url == "https://gitlab.com/api/v4/projects/group%2Fsub%2Frepo/merge_requests/7/notes"
    assert "glpat-verySecretGitLabToken1234" not in json.dumps(gl_body)


# ---------------------------------------------------------------------------
# Unit tests: 5-field cron validator & compute_next_run
# ---------------------------------------------------------------------------


def test_cron_validation_and_next_run():
    validate_cron_expr("* * * * *")
    validate_cron_expr("*/15 * * * *")
    validate_cron_expr("0 9 * * 1-5")
    validate_cron_expr("0,30 10-14/2 * * 7")
    validate_cron_expr("0 0 * * 5-7")

    for bad in [
        "",
        "* * * *",
        "* * * * * *",
        "60 * * * *",
        "* 24 * * *",
        "* * 0 * *",
        "* * 32 * *",
        "* * * 13 *",
        "* * * * 8",
        "*/0 * * * *",
        "*/99 * * * *",
        "10-5 * * * *",
        "5/15 * * * *",
        "1,,2 * * * *",
        "abc * * * *",
    ]:
        with pytest.raises(ValueError):
            validate_cron_expr(bad)

    with pytest.raises(ValueError):
        compute_next_run("0 0 31 2 *", datetime(2026, 1, 1, tzinfo=UTC))

    # Strictly after after_dt (even on exact minute boundary)
    assert compute_next_run("*/15 * * * *", datetime(2026, 1, 1, 10, 0, 0, tzinfo=UTC)) == datetime(
        2026, 1, 1, 10, 15, tzinfo=UTC
    )
    # Naive datetime treated as UTC
    assert compute_next_run("30 9 * * *", datetime(2026, 1, 1, 10, 0)) == datetime(
        2026, 1, 2, 9, 30, tzinfo=UTC
    )
    # 7 -> Sunday: 2026-01-03 is Saturday; next Sunday is 2026-01-04
    assert compute_next_run("0 8 * * 7", datetime(2026, 1, 3, 12, 0, tzinfo=UTC)) == datetime(
        2026, 1, 4, 8, 0, tzinfo=UTC
    )
    # Mon-Fri skips weekend: 2026-01-02 is Friday
    assert compute_next_run("0 9 * * 1-5", datetime(2026, 1, 2, 10, 0, tzinfo=UTC)) == datetime(
        2026, 1, 5, 9, 0, tzinfo=UTC
    )
    # Standard DOM+DOW OR semantics: 15th OR Friday (2026-01-02 is Friday)
    assert compute_next_run("0 9 15 * 5", datetime(2026, 1, 1, 0, 0, tzinfo=UTC)) == datetime(
        2026, 1, 2, 9, 0, tzinfo=UTC
    )
    # Leap year Feb 29
    assert compute_next_run("0 0 29 2 *", datetime(2026, 1, 1, 0, 0, tzinfo=UTC)) == datetime(
        2028, 2, 29, 0, 0, tzinfo=UTC
    )


# ---------------------------------------------------------------------------
# Integration fixture & tests: tick_due_schedules + REST API
# ---------------------------------------------------------------------------


@pytest.fixture
async def automation_env(monkeypatch):
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    owner = User(
        id=str(uuid4()),
        email="owner@example.com",
        hashed_password="x",
        full_name="Owner",
        role="member",
        is_active=True,
    )
    member = User(
        id=str(uuid4()),
        email="member@example.com",
        hashed_password="x",
        full_name="Member",
        role="member",
        is_active=True,
    )
    viewer = User(
        id=str(uuid4()),
        email="viewer@example.com",
        hashed_password="x",
        full_name="Viewer",
        role="member",
        is_active=True,
    )
    outsider = User(
        id=str(uuid4()),
        email="outsider@example.com",
        hashed_password="x",
        full_name="Outsider",
        role="member",
        is_active=True,
    )
    project_a = Project(
        id=str(uuid4()),
        name="Project A",
        source_type="repository",
        repository_url="https://github.com/org/repo-a",
        repository_type="github",
        owner_id=owner.id,
    )
    project_b = Project(
        id=str(uuid4()),
        name="Project B",
        source_type="repository",
        repository_url="https://github.com/org/repo-b",
        repository_type="github",
        owner_id=owner.id,
    )
    async with session_factory() as db:
        db.add_all(
            [
                owner,
                member,
                viewer,
                outsider,
                project_a,
                project_b,
                ProjectMember(
                    id=str(uuid4()), project_id=project_a.id, user_id=member.id, role="member"
                ),
                ProjectMember(
                    id=str(uuid4()), project_id=project_a.id, user_id=viewer.id, role="viewer"
                ),
            ]
        )
        await db.commit()

    current_user_holder = {"user": owner}
    dispatched: list[str] = []

    async def fake_dispatch(task_id: str) -> None:
        dispatched.append(task_id)

    monkeypatch.setattr(automation, "_dispatch_task_async", fake_dispatch)

    app = FastAPI()
    app.include_router(automation.router, prefix="/api/v1")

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
            "member": member,
            "viewer": viewer,
            "outsider": outsider,
            "project_a": project_a,
            "project_b": project_b,
            "user_holder": current_user_holder,
            "dispatched": dispatched,
        }

    await engine.dispose()


@pytest.mark.asyncio
async def test_tick_due_schedules_idempotency_and_concurrency(automation_env):
    sf = automation_env["session_factory"]
    owner = automation_env["owner"]
    project = automation_env["project_a"]
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)

    due_id = str(uuid4())
    future_id = str(uuid4())
    disabled_id = str(uuid4())
    bad_cron_id = str(uuid4())

    async with sf() as db:
        db.add_all(
            [
                ProjectSchedule(
                    id=due_id,
                    project_id=project.id,
                    name="Hourly",
                    cron_expr="0 * * * *",
                    branch="main",
                    audit_profile="deep",
                    enabled=True,
                    next_run_at=now - timedelta(minutes=2),
                    created_by=owner.id,
                ),
                ProjectSchedule(
                    id=future_id,
                    project_id=project.id,
                    name="Future",
                    cron_expr="0 * * * *",
                    enabled=True,
                    next_run_at=now + timedelta(minutes=30),
                    created_by=owner.id,
                ),
                ProjectSchedule(
                    id=disabled_id,
                    project_id=project.id,
                    name="Disabled",
                    cron_expr="0 * * * *",
                    enabled=False,
                    next_run_at=now - timedelta(minutes=5),
                    created_by=owner.id,
                ),
                ProjectSchedule(
                    id=bad_cron_id,
                    project_id=project.id,
                    name="Broken",
                    cron_expr="99 * * * *",
                    enabled=True,
                    next_run_at=now - timedelta(minutes=1),
                    created_by=owner.id,
                ),
            ]
        )
        await db.commit()

    dispatched: list[str] = []

    async def capture(task_id: str) -> None:
        dispatched.append(task_id)

    res1, res2 = await asyncio.gather(
        tick_due_schedules(sf, now=now, dispatcher=capture),
        tick_due_schedules(sf, now=now, dispatcher=capture),
    )
    assert res1["triggered"] + res2["triggered"] == 1
    assert len(dispatched) == 1

    # Immediate follow-up tick produces zero duplicate tasks.
    res3 = await tick_due_schedules(sf, now=now, dispatcher=capture)
    assert res3["triggered"] == 0
    assert len(dispatched) == 1

    async with sf() as db:
        sched = await db.get(ProjectSchedule, due_id)
        broken = await db.get(ProjectSchedule, bad_cron_id)
        task = await db.get(AgentTask, dispatched[0])
        assert sched is not None and sched.last_task_id == dispatched[0]
        assert sched.last_status == "queued"
        assert sched.next_run_at is not None
        next_utc = (
            sched.next_run_at.replace(tzinfo=UTC)
            if sched.next_run_at.tzinfo is None
            else sched.next_run_at.astimezone(UTC)
        )
        assert next_utc == datetime(2026, 6, 1, 13, 0, tzinfo=UTC)
        assert (
            broken is not None and broken.enabled is False and broken.last_status == "invalid_cron"
        )
        assert task is not None
        assert task.branch_name == "main"
        assert task.audit_profile == "deep"
        assert task.created_by == owner.id


@pytest.mark.asyncio
async def test_tick_due_schedules_pg_advisory_lock_contention():
    class FakeBind:
        dialect = MagicMock(name="dialect")

    FakeBind.dialect.name = "postgresql"

    class FakeSession:
        def get_bind(self):
            return FakeBind()

        async def scalar(self, stmt):
            return False

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    result = await tick_due_schedules(lambda: FakeSession(), now=datetime.now(UTC))
    assert result == {
        "locked": False,
        "checked": 0,
        "triggered": 0,
        "skipped": 0,
        "task_ids": [],
    }


@pytest.mark.asyncio
async def test_webhook_crud_rbac_secret_redaction_and_receiver(automation_env):
    client: httpx.AsyncClient = automation_env["client"]
    sf = automation_env["session_factory"]
    project_a = automation_env["project_a"]
    project_b = automation_env["project_b"]
    holder = automation_env["user_holder"]
    dispatched = automation_env["dispatched"]

    secret_a = "whsec_project_a_secret_123456"
    secret_a_rotated = "whsec_project_a_rotated_654321"
    pr_token = "ghp_project_a_pr_token_abcdef"

    # RBAC checks: outsider 403, viewer/member GET ok but mutate 403
    holder["user"] = automation_env["outsider"]
    assert (await client.get(f"/api/v1/projects/{project_a.id}/webhooks")).status_code == 403

    for non_admin in (automation_env["viewer"], automation_env["member"]):
        holder["user"] = non_admin
        assert (await client.get(f"/api/v1/projects/{project_a.id}/webhooks")).status_code == 200
        assert (
            await client.post(
                f"/api/v1/projects/{project_a.id}/webhooks",
                json={"provider": "github", "name": "Nope", "secret": secret_a},
            )
        ).status_code == 403

    # Owner creates GitHub webhook (auto_comment_pr defaults to False)
    holder["user"] = automation_env["owner"]
    create_res = await client.post(
        f"/api/v1/projects/{project_a.id}/webhooks",
        json={
            "provider": "github",
            "name": "GH PR Audit",
            "secret": secret_a,
            "pr_token": pr_token,
            "audit_profile": "quick",
            "target_branch": "main",
        },
    )
    assert create_res.status_code == 201
    wh = create_res.json()
    assert wh["has_secret"] is True
    assert wh["has_pr_token"] is True
    assert wh["auto_comment_pr"] is False
    assert wh["callback_path"] == f"/api/v1/webhooks/github/{project_a.id}"
    assert secret_a not in create_res.text
    assert pr_token not in create_res.text

    # Stored encrypted in DB (no plaintext)
    async with sf() as db:
        row = await db.get(ProjectWebhook, wh["id"])
        assert row is not None
        assert secret_a not in row.encrypted_secret
        assert pr_token not in (row.encrypted_pr_token or "")

    # GET never leaks secrets
    list_res = await client.get(f"/api/v1/projects/{project_a.id}/webhooks")
    assert list_res.status_code == 200
    assert secret_a not in list_res.text
    assert pr_token not in list_res.text

    # Receiver rejects missing/wrong/malformed signature and cross-project replay
    pr_body = json.dumps(_github_pr_payload(base_ref="main", branch="feat/pr-1")).encode("utf-8")
    assert (
        await client.post(
            f"/api/v1/webhooks/github/{project_a.id}",
            content=pr_body,
            headers={"X-GitHub-Event": "pull_request"},
        )
    ).status_code == 401
    assert (
        await client.post(
            f"/api/v1/webhooks/github/{project_a.id}",
            content=pr_body,
            headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": "sha256=deadbeef"},
        )
    ).status_code == 401
    assert (
        await client.post(
            f"/api/v1/webhooks/github/{project_b.id}",
            content=pr_body,
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": _gh_sig(secret_a, pr_body),
            },
        )
    ).status_code == 401

    # Ping event ignored cleanly with 202
    ping_body = b'{"zen":"keep it simple"}'
    ping_res = await client.post(
        f"/api/v1/webhooks/github/{project_a.id}",
        content=ping_body,
        headers={"X-GitHub-Event": "ping", "X-Hub-Signature-256": _gh_sig(secret_a, ping_body)},
    )
    assert ping_res.status_code == 202
    assert ping_res.json()["status"] == "ignored"
    assert len(dispatched) == 0

    # Non-matching target_branch ignored cleanly
    other_branch_body = json.dumps(_github_pr_payload(base_ref="staging", branch="feat/x")).encode(
        "utf-8"
    )
    ignored_branch = await client.post(
        f"/api/v1/webhooks/github/{project_a.id}",
        content=other_branch_body,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": _gh_sig(secret_a, other_branch_body),
        },
    )
    assert ignored_branch.status_code == 202
    assert ignored_branch.json()["status"] == "ignored_branch"

    # Unsafe git ref rejected with 400
    bad_ref_body = json.dumps(_github_pr_payload(base_ref="main", branch="--upload-pack")).encode(
        "utf-8"
    )
    bad_ref_res = await client.post(
        f"/api/v1/webhooks/github/{project_a.id}",
        content=bad_ref_body,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": _gh_sig(secret_a, bad_ref_body),
        },
    )
    assert bad_ref_res.status_code == 400

    # Valid PR webhook creates incremental AgentTask
    ok_res = await client.post(
        f"/api/v1/webhooks/github/{project_a.id}",
        content=pr_body,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": _gh_sig(secret_a, pr_body),
        },
    )
    assert ok_res.status_code == 202
    payload = ok_res.json()
    assert payload["accepted"] is True
    assert payload["diff_base"] == "main"
    assert payload["branch_name"] == "feat/pr-1"
    task_id = payload["task_id"]
    assert dispatched == [task_id]

    async with sf() as db:
        task = await db.get(AgentTask, task_id)
        updated_wh = await db.get(ProjectWebhook, wh["id"])
        assert task is not None
        assert task.diff_base == "main"
        assert task.branch_name == "feat/pr-1"
        assert task.audit_profile == "quick"
        assert task.provenance["source"] == "webhook"
        assert updated_wh is not None
        assert updated_wh.last_status == "queued"
        assert updated_wh.last_task_id == task_id

    # Rotate secret: old rejected, new accepted
    patch_res = await client.patch(
        f"/api/v1/projects/{project_a.id}/webhooks/{wh['id']}",
        json={"secret": secret_a_rotated, "clear_pr_token": True},
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["has_pr_token"] is False
    assert secret_a_rotated not in patch_res.text

    assert (
        await client.post(
            f"/api/v1/webhooks/github/{project_a.id}",
            content=pr_body,
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": _gh_sig(secret_a, pr_body),
            },
        )
    ).status_code == 401
    assert (
        await client.post(
            f"/api/v1/webhooks/github/{project_a.id}",
            content=pr_body,
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": _gh_sig(secret_a_rotated, pr_body),
            },
        )
    ).status_code == 202

    # GitLab webhook creation & receiver
    gl_token = "gl_secret_token_abcdef123456"
    gl_create = await client.post(
        f"/api/v1/projects/{project_a.id}/webhooks",
        json={"provider": "gitlab", "name": "GL MR", "secret": gl_token},
    )
    assert gl_create.status_code == 201
    gl_body = json.dumps(_gitlab_mr_payload()).encode("utf-8")
    assert (
        await client.post(
            f"/api/v1/webhooks/gitlab/{project_a.id}",
            content=gl_body,
            headers={"X-Gitlab-Event": "Merge Request Hook", "X-Gitlab-Token": "wrong"},
        )
    ).status_code == 401
    gl_ok = await client.post(
        f"/api/v1/webhooks/gitlab/{project_a.id}",
        content=gl_body,
        headers={"X-Gitlab-Event": "Merge Request Hook", "X-Gitlab-Token": gl_token},
    )
    assert gl_ok.status_code == 202
    assert gl_ok.json()["diff_base"] == "develop"
    assert gl_ok.json()["branch_name"] == "fix/sql"

    # Cross-project delete fails with 404; valid delete removes row
    assert (
        await client.delete(f"/api/v1/projects/{project_b.id}/webhooks/{wh['id']}")
    ).status_code == 404
    assert (
        await client.delete(f"/api/v1/projects/{project_a.id}/webhooks/{wh['id']}")
    ).status_code == 200
    assert (
        await client.post(
            f"/api/v1/webhooks/github/{project_a.id}",
            content=pr_body,
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": _gh_sig(secret_a_rotated, pr_body),
            },
        )
    ).status_code == 401


@pytest.mark.asyncio
async def test_schedule_crud_rbac_and_run_now(automation_env):
    client: httpx.AsyncClient = automation_env["client"]
    sf = automation_env["session_factory"]
    project_a = automation_env["project_a"]
    project_b = automation_env["project_b"]
    holder = automation_env["user_holder"]
    dispatched = automation_env["dispatched"]

    # Invalid cron rejected
    holder["user"] = automation_env["owner"]
    assert (
        await client.post(
            f"/api/v1/projects/{project_a.id}/schedules",
            json={"name": "Bad", "cron_expr": "*/0 * * * *"},
        )
    ).status_code == 400

    # Create valid schedule
    create_res = await client.post(
        f"/api/v1/projects/{project_a.id}/schedules",
        json={
            "name": "Nightly",
            "cron_expr": "0 2 * * *",
            "branch": "main",
            "audit_profile": "deep",
        },
    )
    assert create_res.status_code == 201
    sched = create_res.json()
    assert sched["next_run_at"] is not None
    initial_next = sched["next_run_at"]

    # RBAC: viewer can read, cannot create/patch/delete/run-now
    holder["user"] = automation_env["viewer"]
    assert (await client.get(f"/api/v1/projects/{project_a.id}/schedules")).status_code == 200
    assert (
        await client.post(
            f"/api/v1/projects/{project_a.id}/schedules",
            json={"name": "Nope", "cron_expr": "0 3 * * *"},
        )
    ).status_code == 403
    assert (
        await client.post(f"/api/v1/projects/{project_a.id}/schedules/{sched['id']}/run-now")
    ).status_code == 403

    # RBAC: member cannot mutate schedule config, CAN trigger run-now (SCAN perm)
    holder["user"] = automation_env["member"]
    assert (
        await client.patch(
            f"/api/v1/projects/{project_a.id}/schedules/{sched['id']}",
            json={"name": "Hacked"},
        )
    ).status_code == 403
    run_res = await client.post(f"/api/v1/projects/{project_a.id}/schedules/{sched['id']}/run-now")
    assert run_res.status_code == 202
    run_task_id = run_res.json()["task_id"]
    assert run_task_id in dispatched

    async with sf() as db:
        rows = (await db.scalars(select(AgentTask).where(AgentTask.id == run_task_id))).all()
        assert len(rows) == 1
        assert rows[0].branch_name == "main"
        assert rows[0].audit_profile == "deep"

    # PATCH cron_expr recomputes next_run_at; disabling clears next_run_at
    holder["user"] = automation_env["owner"]
    patch_res = await client.patch(
        f"/api/v1/projects/{project_a.id}/schedules/{sched['id']}",
        json={"cron_expr": "30 4 * * *"},
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["next_run_at"] != initial_next

    disable_res = await client.patch(
        f"/api/v1/projects/{project_a.id}/schedules/{sched['id']}",
        json={"enabled": False},
    )
    assert disable_res.status_code == 200
    assert disable_res.json()["next_run_at"] is None

    # Cross-project isolation + delete
    assert (
        await client.delete(f"/api/v1/projects/{project_b.id}/schedules/{sched['id']}")
    ).status_code == 404
    assert (
        await client.delete(f"/api/v1/projects/{project_a.id}/schedules/{sched['id']}")
    ).status_code == 200
