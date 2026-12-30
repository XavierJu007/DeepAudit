"""Tests for ShadowLens v24 DevSecOps Closed Loop."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import socket
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.endpoints import automation
from app.cli import shadowlens_cli
from app.core.encryption import SENSITIVE_OTHER_FIELDS, encrypt_config, encrypt_sensitive_data
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import AgentFinding, AgentTask
from app.models.automation import ProjectSchedule, ProjectWebhook
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.models.user_config import UserConfig
from app.services import outbound_notify, pr_review_service
from app.services.finding_diff import compute_finding_fingerprint
from app.services.outbound_notify import (
    create_alert_channel,
    delete_alert_channel,
    delete_automation_domain,
    dispatch_task_alerts,
    get_alert_channel,
    get_automation_domain,
    mask_webhook_url,
    serialize_alert_channel,
    set_automation_domain,
    update_alert_channel,
    validate_outbound_webhook_url,
)
from app.services.pr_review_service import (
    build_pr_review_plan,
    publish_pr_review,
    unified_diff_to_suggestion,
)
from app.services.schedule_service import tick_due_schedules


def _public_resolver(host: str, port: int, **_kwargs: object) -> list[tuple]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


def _gh_sig(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


# ---------------------------------------------------------------------------
# SSRF validation & masking
# ---------------------------------------------------------------------------


def test_validate_outbound_webhook_url_ssrf_rules():
    assert (
        validate_outbound_webhook_url(
            "https://hooks.slack.com/services/T1/B2/SECRET?token=abc",
            resolver=_public_resolver,
        )
        == "https://hooks.slack.com/services/T1/B2/SECRET?token=abc"
    )
    assert (
        validate_outbound_webhook_url("https://93.184.216.34/webhook")
        == "https://93.184.216.34/webhook"
    )

    rejected = [
        "",
        "http://hooks.slack.com/services/T1/B2/SECRET",
        "ftp://hooks.slack.com/hook",
        "https://user:pass@hooks.slack.com/services/T1/B2/SECRET",
        "https://localhost/hook",
        "https://api.localhost/hook",
        "https://printer.local/hook",
        "https://metadata.internal/hook",
        "https://127.0.0.1/hook",
        "https://10.0.0.5/hook",
        "https://172.16.0.9/hook",
        "https://192.168.1.10/hook",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/hook",
        "https://100.127.255.254/hook",
        "https://224.0.0.1/hook",
        "https://240.0.0.1/hook",
        "https://0.0.0.0/hook",
        "https://[::1]/hook",
        "https://[::ffff:127.0.0.1]/hook",
        "https://[fe80::1]/hook",
        "https://hooks.slack.com/hook\\evil",
        "https://hooks.slack.com/hook\nfoo",
    ]
    for bad in rejected:
        with pytest.raises(ValueError):
            validate_outbound_webhook_url(bad, resolver=_public_resolver)

    def mixed_resolver(_host: str, port: int) -> list[tuple]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("100.64.10.2", port)),
        ]

    with pytest.raises(ValueError):
        validate_outbound_webhook_url("https://rebind.example.com/hook", resolver=mixed_resolver)

    def empty_resolver(_host: str, _port: int) -> list[tuple]:
        return []

    with pytest.raises(ValueError):
        validate_outbound_webhook_url("https://empty.example.com/hook", resolver=empty_resolver)

    def failing_resolver(_host: str, _port: int) -> list[tuple]:
        raise OSError("NXDOMAIN")

    with pytest.raises(ValueError):
        validate_outbound_webhook_url("https://missing.example.com/hook", resolver=failing_resolver)


def test_mask_webhook_url_hides_query_and_hook_tokens():
    dt = mask_webhook_url("https://oapi.dingtalk.com/robot/send?access_token=dt_secret_999&foo=bar")
    assert "dt_secret_999" not in dt
    assert "bar" not in dt
    assert "access_token=***" in dt

    wc = mask_webhook_url("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=wc_secret_123")
    assert "wc_secret_123" not in wc
    assert "key=***" in wc

    fs = mask_webhook_url("https://open.feishu.cn/open-apis/bot/v2/hook/fs_hook_token_xyz")
    assert "fs_hook_token_xyz" not in fs
    assert "/hook/***" in fs

    sl = mask_webhook_url("https://hooks.slack.com/services/T111/B222/secretSlackToken")
    assert "secretSlackToken" not in sl
    assert "/services/***" in sl


# ---------------------------------------------------------------------------
# Sidecar stores: alert channels & automation_meta
# ---------------------------------------------------------------------------


def test_alert_channel_and_automation_meta_sidecars(tmp_path, monkeypatch):
    ch_dir = tmp_path / "alert_channels"
    meta_dir = tmp_path / "automation_meta"
    monkeypatch.setenv("SHADOWLENS_ALERT_CHANNELS_DIR", str(ch_dir))
    monkeypatch.setenv("SHADOWLENS_AUTOMATION_META_DIR", str(meta_dir))

    secret = "ch_secret_super_value_1234"
    created = create_alert_channel(
        "proj-1",
        name="DingTalk Alerts",
        provider="dingtalk",
        url="https://oapi.dingtalk.com/robot/send?access_token=tok_abc_987",
        secret=secret,
        events=["audit_completed", "audit_failed"],
        domains=["security", "performance"],
        min_severity="high",
        only_if_new_findings=True,
        resolver=_public_resolver,
    )
    ch_file = ch_dir / "proj-1.json"
    assert ch_file.is_file()
    assert stat.S_IMODE(os.stat(ch_file).st_mode) == 0o600
    assert secret not in ch_file.read_text(encoding="utf-8")

    serialized = serialize_alert_channel(created)
    assert serialized["has_secret"] is True
    assert serialized["secret_preview"] == "••••1234"
    assert secret not in json.dumps(serialized)
    assert "tok_abc_987" not in serialized["url_masked"]

    with pytest.raises(ValueError):
        update_alert_channel(
            "proj-1",
            created["id"],
            updates={"url": "https://127.0.0.1/evil"},
            resolver=_public_resolver,
        )

    updated = update_alert_channel(
        "proj-1",
        created["id"],
        updates={"name": "Renamed"},
        clear_secret=True,
        resolver=_public_resolver,
    )
    assert updated is not None and updated["name"] == "Renamed"
    assert serialize_alert_channel(updated)["has_secret"] is False

    assert get_alert_channel("proj-1", created["id"]) is not None
    assert delete_alert_channel("proj-1", created["id"]) is True
    assert delete_alert_channel("proj-1", created["id"]) is False
    assert not ch_file.exists()

    with pytest.raises(ValueError):
        create_alert_channel(
            "../evil",
            name="Bad",
            provider="generic",
            url="https://example.com/hook",
            resolver=_public_resolver,
        )

    # Automation meta sidecar
    assert get_automation_domain("proj-1", "webhooks", "wh-1") == "security"
    assert set_automation_domain("proj-1", "webhooks", "wh-1", "quality") == "quality"
    assert set_automation_domain("proj-1", "schedules", "sc-1", "performance") == "performance"
    assert get_automation_domain("proj-1", "webhooks", "wh-1") == "quality"
    assert get_automation_domain("proj-1", "schedules", "sc-1") == "performance"

    meta_file = meta_dir / "proj-1.json"
    assert meta_file.is_file()
    raw_meta = json.loads(meta_file.read_text(encoding="utf-8"))
    assert raw_meta == {
        "webhooks": {"wh-1": {"audit_domain": "quality"}},
        "schedules": {"sc-1": {"audit_domain": "performance"}},
    }

    delete_automation_domain("proj-1", "webhooks", "wh-1")
    assert get_automation_domain("proj-1", "webhooks", "wh-1") == "security"
    assert meta_file.is_file()
    delete_automation_domain("proj-1", "schedules", "sc-1")
    assert not meta_file.exists()


# ---------------------------------------------------------------------------
# Provider signing & concurrent dispatch_task_alerts
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dispatch_task_alerts_all_providers_signing_filtering_and_errors(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("SHADOWLENS_ALERT_CHANNELS_DIR", str(tmp_path / "channels"))
    feishu_secret = "feishu_hmac_secret_123456"
    dt_secret = "dingtalk_hmac_secret_123456"
    generic_secret = "generic_hmac_secret_123456"
    leaked_tok = "ghp_shouldNeverLeakInAlertBody123"

    create_alert_channel(
        "proj-x",
        name="Feishu",
        provider="feishu",
        url="https://open.feishu.cn/open-apis/bot/v2/hook/fs_tok_1",
        secret=feishu_secret,
        events=["audit_completed"],
        domains=["security"],
        min_severity="high",
        resolver=_public_resolver,
    )
    create_alert_channel(
        "proj-x",
        name="DingTalk",
        provider="dingtalk",
        url="https://oapi.dingtalk.com/robot/send?access_token=dt_tok_2",
        secret=dt_secret,
        events=["audit_completed"],
        domains=["all"],
        min_severity="medium",
        only_if_new_findings=True,
        resolver=_public_resolver,
    )
    create_alert_channel(
        "proj-x",
        name="Slack",
        provider="slack",
        url="https://hooks.slack.com/services/T1/B2/sl_tok_3",
        events=["audit_completed"],
        domains=["all"],
        min_severity="high",
        resolver=_public_resolver,
    )
    create_alert_channel(
        "proj-x",
        name="WeCom",
        provider="wecom",
        url="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=wc_tok_4",
        events=["audit_completed"],
        domains=["quality"],  # Should NOT match security task
        min_severity="low",
        resolver=_public_resolver,
    )
    create_alert_channel(
        "proj-x",
        name="Generic",
        provider="generic",
        url="https://alerts.example.com/hook?api_key=gen_qtok_5",
        secret=generic_secret,
        events=["audit_completed", "audit_failed"],
        domains=["all"],
        min_severity="high",
        resolver=_public_resolver,
    )
    create_alert_channel(
        "proj-x",
        name="Disabled",
        provider="slack",
        url="https://hooks.slack.com/services/T1/B2/disabled",
        enabled=False,
        events=["audit_completed"],
        resolver=_public_resolver,
    )

    seen: list[tuple[str, dict[str, str], bytes]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), dict(request.headers), request.content))
        if "hooks.slack.com" in str(request.url):
            return httpx.Response(500, text="upstream err with sl_tok_3")
        return httpx.Response(200, json={"ok": True})

    summary = {
        "task_id": "t-1",
        "task_name": f"Audit with {leaked_tok}",
        "status": "completed",
        "audit_domain": "security",
        "findings_count": 2,
        "critical_count": 0,
        "high_count": 1,
        "medium_count": 1,
        "low_count": 0,
        "new_findings_count": 1,
    }
    res = await dispatch_task_alerts(
        "proj-x",
        summary,
        event="audit_completed",
        transport=httpx.MockTransport(handler),
        resolver=_public_resolver,
    )
    # Feishu, DingTalk, Slack, Generic matched; WeCom (domain) and Disabled skipped
    assert res["matched"] == 4
    assert res["sent"] == 3
    assert res["failed"] == 1
    assert "sl_tok_3" not in json.dumps(res)
    assert generic_secret not in json.dumps(res)
    assert "gen_qtok_5" not in json.dumps(res)

    by_host = {urlsplit(url).hostname: (url, hdrs, body) for url, hdrs, body in seen}
    assert "qyapi.weixin.qq.com" not in by_host

    # Feishu HMAC verification
    _, _, fs_raw = by_host["open.feishu.cn"]
    fs_json = json.loads(fs_raw.decode("utf-8"))
    assert leaked_tok not in fs_raw.decode("utf-8")
    expected_fs = base64.b64encode(
        hmac.new(f"{fs_json['timestamp']}\n{feishu_secret}".encode(), b"", hashlib.sha256).digest()
    ).decode("utf-8")
    assert fs_json["sign"] == expected_fs

    # DingTalk HMAC + preserved access_token
    dt_url, _, _ = by_host["oapi.dingtalk.com"]
    dt_qs = parse_qs(urlsplit(dt_url).query)
    assert dt_qs["access_token"] == ["dt_tok_2"]
    expected_dt = base64.b64encode(
        hmac.new(
            dt_secret.encode("utf-8"),
            f"{dt_qs['timestamp'][0]}\n{dt_secret}".encode(),
            hashlib.sha256,
        ).digest()
    ).decode("utf-8")
    assert dt_qs["sign"][0] == expected_dt

    # Generic X-ShadowLens-Signature-256 verification
    _, gen_hdrs, gen_raw = by_host["alerts.example.com"]
    expected_gen = "sha256=" + hmac.new(generic_secret.encode(), gen_raw, hashlib.sha256).hexdigest()
    assert gen_hdrs["x-shadowlens-signature-256"] == expected_gen
    assert leaked_tok not in gen_raw.decode("utf-8")

    # only_if_new_findings=True suppresses when new_findings_count is 0 or absent
    seen.clear()
    res_no_new = await dispatch_task_alerts(
        "proj-x",
        {**summary, "new_findings_count": 0},
        event="audit_completed",
        transport=httpx.MockTransport(handler),
        resolver=_public_resolver,
    )
    assert res_no_new["matched"] == 3  # DingTalk skipped

    # audit_failed bypasses min_severity and only_if_new_findings
    seen.clear()
    res_fail = await dispatch_task_alerts(
        "proj-x",
        {"task_id": "t-fail", "task_name": "Boom", "status": "failed", "audit_domain": "security"},
        event="audit_failed",
        transport=httpx.MockTransport(handler),
        resolver=_public_resolver,
    )
    assert res_fail["matched"] == 1
    assert res_fail["sent"] == 1


# ---------------------------------------------------------------------------
# PR review suggestion parser, planner, and publisher
# ---------------------------------------------------------------------------


def test_unified_diff_to_suggestion_cases():
    single_diff = (
        "--- a/app/db.py\n"
        "+++ b/app/db.py\n"
        "@@ -10,4 +10,4 @@\n"
        " def query(cur, uid):\n"
        "-    return cur.execute(f'SELECT * FROM u WHERE id={uid}')\n"
        "+    return cur.execute('SELECT * FROM u WHERE id=?', (uid,))\n"
        " \n"
        " def other():\n"
    )
    assert unified_diff_to_suggestion(single_diff, "app/db.py") == (
        11,
        11,
        "    return cur.execute('SELECT * FROM u WHERE id=?', (uid,))",
    )

    pure_insert = (
        "--- a/app/auth.py\n"
        "+++ b/app/auth.py\n"
        "@@ -5,2 +5,3 @@\n"
        " def login(user):\n"
        "+    verify_csrf()\n"
        "     return ok(user)\n"
    )
    assert unified_diff_to_suggestion(pure_insert, "app/auth.py") == (
        5,
        5,
        "def login(user):\n    verify_csrf()",
    )

    # Multi-file -> None
    multi_file = (
        "--- a/a.py\n+++ b/a.py\n@@ -1,1 +1,1 @@\n-x\n+y\n"
        "--- a/b.py\n+++ b/b.py\n@@ -1,1 +1,1 @@\n-x\n+y\n"
    )
    assert unified_diff_to_suggestion(multi_file, "a.py") is None

    # Multi-hunk -> None
    multi_hunk = (
        "--- a/a.py\n+++ b/a.py\n"
        "@@ -1,1 +1,1 @@\n-x\n+y\n"
        "@@ -10,1 +10,1 @@\n-a\n+b\n"
    )
    assert unified_diff_to_suggestion(multi_hunk, "a.py") is None

    # Wrong target file / /dev/null / unparseable -> None
    assert unified_diff_to_suggestion(single_diff, "app/other.py") is None
    assert (
        unified_diff_to_suggestion(
            "--- /dev/null\n+++ b/new.py\n@@ -0,0 +1,1 @@\n+x\n", "new.py"
        )
        is None
    )
    assert unified_diff_to_suggestion("Just add input validation", "app/db.py") is None


def test_build_pr_review_plan_filtering_grouping_and_cap():
    persistent = {
        "id": "f-base",
        "vulnerability_type": "xss",
        "severity": "high",
        "title": "Persistent XSS",
        "file_path": "web.py",
        "line_start": 3,
        "code_snippet": "return html(user)",
    }
    baseline_fp = compute_finding_fingerprint(persistent)

    findings = [
        persistent,
        {
            "id": "f-sec",
            "vulnerability_type": "sql_injection",
            "severity": "critical",
            "issue_domain": "security",
            "title": "SQLi in query",
            "file_path": "app/db.py",
            "line_start": 11,
            "code_snippet": "cur.execute(f'SELECT {x}')",
            "suggestion": "Use parameterized query.",
            "fix_diff": (
                "--- a/app/db.py\n+++ b/app/db.py\n@@ -11,1 +11,1 @@\n"
                "-cur.execute(f'SELECT {x}')\n"
                "+cur.execute('SELECT ?', (x,))\n"
            ),
        },
        {
            "id": "f-qual",
            "vulnerability_type": "god_class",
            "severity": "medium",
            "issue_domain": "quality",
            "title": "Oversized service class",
            "file_path": "app/svc.py",
            "line_start": 1,
            "code_snippet": "class Huge: pass",
        },
        {
            "id": "f-perf",
            "vulnerability_type": "n_plus_one",
            "severity": "low",
            "issue_domain": "performance",
            "title": "N+1 query in loop",
            "file_path": "app/list.py",
            "line_start": 20,
            "code_snippet": "for u in users: db.get(u.id)",
        },
        {
            "id": "f-fp",
            "vulnerability_type": "ssrf",
            "severity": "critical",
            "status": "false_positive",
            "title": "False positive SSRF",
            "file_path": "app/net.py",
            "line_start": 5,
        },
        {
            "id": "f-ar",
            "vulnerability_type": "csrf",
            "severity": "high",
            "status": "accepted_risk",
            "title": "Accepted risk CSRF",
            "file_path": "app/web.py",
            "line_start": 9,
        },
        {
            "id": "f-wf",
            "vulnerability_type": "idor",
            "severity": "high",
            "status": "wont_fix",
            "title": "Wont fix IDOR",
            "file_path": "app/api.py",
            "line_start": 12,
        },
        {
            "id": "f-meta-sup",
            "vulnerability_type": "rce",
            "severity": "critical",
            "title": "Suppressed via metadata",
            "file_path": "app/exec.py",
            "line_start": 2,
            "finding_metadata": {"suppression": {"active": True}},
        },
    ]

    plan = build_pr_review_plan(
        findings,
        baseline_fingerprints={baseline_fp},
        suppressed_fingerprints={compute_finding_fingerprint(findings[-1])},
        only_new=True,
        max_inline_comments=2,
        commit_sha="a" * 40,
    )
    assert plan["suppressed_count"] == 4
    assert plan["baseline_filtered_count"] == 1
    assert plan["active_count"] == 3
    assert plan["inline_comments_count"] == 2
    assert plan["inline_comments_truncated"] == 1
    assert plan["domain_counts"] == {"security": 1, "quality": 1, "performance": 1}
    assert plan["commit_status"] == "failure"
    assert "### Security (1)" in plan["summary_markdown"]
    assert "### Quality (1)" in plan["summary_markdown"]
    assert "### Performance (1)" in plan["summary_markdown"]

    first_inline = plan["inline_comments"][0]
    assert first_inline["has_suggestion"] is True
    assert "```suggestion" in first_inline["body"]
    assert "[CRITICAL] [SECURITY]" in first_inline["body"]
    assert "cur.execute('SELECT ?', (x,))" in first_inline["body"]

    # When critical/high are suppressed, commit_status is success
    clean_plan = build_pr_review_plan(
        findings,
        baseline_fingerprints={baseline_fp},
        suppressed_fingerprints={
            plan["active_findings"][0]["fingerprint"],
            compute_finding_fingerprint(findings[-1]),
        },
        only_new=True,
    )
    assert clean_plan["commit_status"] == "success"


@pytest.mark.asyncio
async def test_publish_pr_review_dry_run_ssrf_github_and_gitlab():
    plan = build_pr_review_plan(
        [
            {
                "id": "f1",
                "vulnerability_type": "sql_injection",
                "severity": "high",
                "issue_domain": "security",
                "title": "SQLi",
                "file_path": "app/db.py",
                "line_start": 10,
                "fix_diff": "--- a/app/db.py\n+++ b/app/db.py\n@@ -10,1 +10,1 @@\n-bad\n+good\n",
            }
        ],
        commit_sha="1" * 40,
    )

    # SSRF api_base rejected even in dry_run
    with pytest.raises(ValueError):
        await publish_pr_review(
            plan,
            provider="github",
            repo="org/repo",
            pr_number=42,
            api_base="https://127.0.0.1/api",
            dry_run=True,
            resolver=_public_resolver,
        )

    with pytest.raises(ValueError):
        await publish_pr_review(
            plan,
            provider="github",
            repo="org/../evil",
            pr_number=42,
            dry_run=True,
            resolver=_public_resolver,
        )

    # Dry run makes zero HTTP calls and needs no token
    called = False

    def fail_if_called(_req: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    preview = await publish_pr_review(
        plan,
        provider="github",
        repo="org/repo",
        pr_number=42,
        token=None,
        dry_run=True,
        post_commit_status=True,
        transport=httpx.MockTransport(fail_if_called),
        resolver=_public_resolver,
    )
    assert called is False
    assert preview["dry_run"] is True
    assert preview["posted"] is False
    assert len(preview["requests"]) == 2

    # Live GitHub review + commit status
    captured: list[tuple[str, dict]] = []
    gh_tok = "ghp_superSecretLiveToken999"

    def ok_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "diff_refs": {
                        "base_sha": "0" * 40,
                        "start_sha": "0" * 40,
                        "head_sha": "1" * 40,
                    }
                },
            )
        captured.append((str(request.url), json.loads(request.content.decode("utf-8"))))
        return httpx.Response(201, json={"id": 1})

    gh_res = await publish_pr_review(
        plan,
        provider="github",
        repo="org/repo",
        pr_number=42,
        token=gh_tok,
        dry_run=False,
        post_commit_status=True,
        transport=httpx.MockTransport(ok_handler),
        resolver=_public_resolver,
    )
    assert gh_res["posted"] is True
    assert gh_tok not in json.dumps(gh_res)
    assert captured[0][0] == "https://api.github.com/repos/org/repo/pulls/42/reviews"
    assert captured[1][0] == f"https://api.github.com/repos/org/repo/statuses/{'1' * 40}"
    assert captured[1][1]["state"] == "failure"

    # Live GitLab discussions + commit status
    captured.clear()
    gl_tok = "glpat_superSecretGitLab999"
    gl_res = await publish_pr_review(
        plan,
        provider="gitlab",
        repo="group/sub/repo",
        pr_number=7,
        token=gl_tok,
        dry_run=False,
        post_commit_status=True,
        transport=httpx.MockTransport(ok_handler),
        resolver=_public_resolver,
    )
    assert gl_res["posted"] is True
    assert gl_tok not in json.dumps(gl_res)
    assert (
        captured[0][0]
        == "https://gitlab.com/api/v4/projects/group%2Fsub%2Frepo/merge_requests/7/discussions"
    )
    assert "position" in captured[1][1]
    assert captured[2][0] == f"https://gitlab.com/api/v4/projects/group%2Fsub%2Frepo/statuses/{'1' * 40}"
    assert captured[2][1]["state"] == "failed"

    # Upstream error scrubs token
    def err_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text=f"bad token {gh_tok}")

    with pytest.raises(RuntimeError) as exc_info:
        await publish_pr_review(
            plan,
            provider="github",
            repo="org/repo",
            pr_number=42,
            token=gh_tok,
            dry_run=False,
            transport=httpx.MockTransport(err_handler),
            resolver=_public_resolver,
        )
    assert gh_tok not in str(exc_info.value)


# ---------------------------------------------------------------------------
# CLI tests: --audit-domain, suppressions, domain column, pr-review
# ---------------------------------------------------------------------------


def test_cli_audit_domain_suppressions_and_pr_review(tmp_path, capsys):
    raw_token = "sl_v24_cli_token_secret_88"
    captured_audit: dict = {}

    def audit_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            captured_audit.update(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, json={"id": "t-99", "status": "completed"})
        return httpx.Response(404)

    code = shadowlens_cli.main(
        [
            "audit",
            "--project-id",
            "proj-1",
            "--audit-domain",
            "performance",
            "--no-wait",
            "--base-url",
            "https://shadowlens.example.com",
            "--token",
            raw_token,
        ],
        transport=httpx.MockTransport(audit_handler),
    )
    assert code == 0
    assert captured_audit["audit_domain"] == "performance"
    _ = capsys.readouterr()

    # SARIF gate excludes accepted/default suppressions but keeps underReview
    sarif_path = tmp_path / "suppressed.sarif"
    sarif_path.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "results": [
                            {
                                "ruleId": "SL-CRIT",
                                "level": "error",
                                "message": {"text": "Suppressed critical"},
                                "properties": {"severity": "critical", "issue_domain": "security"},
                                "suppressions": [{"kind": "external", "status": "accepted"}],
                            },
                            {
                                "ruleId": "SL-DEFAULT-SUP",
                                "level": "error",
                                "message": {"text": "Default accepted"},
                                "properties": {"severity": "high", "issue_domain": "quality"},
                                "suppressions": [{"kind": "inSource"}],
                            },
                            {
                                "ruleId": "SL-PERF",
                                "level": "note",
                                "message": {"text": "Active perf hint"},
                                "properties": {"severity": "low", "issue_domain": "performance"},
                                "suppressions": [{"kind": "external", "status": "underReview"}],
                            },
                        ]
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    sarif_md = tmp_path / "sarif.md"
    assert (
        shadowlens_cli.main(
            ["sarif", str(sarif_path), "--fail-on", "critical,high", "--summary-md", str(sarif_md)]
        )
        == 0
    )
    sarif_md_text = sarif_md.read_text(encoding="utf-8")
    assert "| Severity | Domain | Rule | Location | Message |" in sarif_md_text
    assert "| low | performance |" in sarif_md_text
    assert "Suppressed critical" not in sarif_md_text
    _ = capsys.readouterr()

    # Diff gate excludes suppressed bucket and accepted_risk
    def diff_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "summary": {"new_count": 3, "fixed_count": 0, "persistent_count": 0},
                "suppressed": [{"fingerprint": "fp-sup"}],
                "new_findings": [
                    {
                        "id": "1",
                        "fingerprint": "fp-sup",
                        "severity": "critical",
                        "issue_domain": "security",
                        "title": "Suppressed bucket finding",
                    },
                    {
                        "id": "2",
                        "severity": "high",
                        "status": "accepted_risk",
                        "issue_domain": "security",
                        "title": "Accepted risk finding",
                    },
                    {
                        "id": "3",
                        "severity": "low",
                        "issue_domain": "quality",
                        "title": "Active quality finding",
                    },
                ],
            },
        )

    diff_md = tmp_path / "diff.md"
    assert (
        shadowlens_cli.main(
            [
                "diff",
                "--task-id",
                "t-head",
                "--fail-on",
                "critical,high",
                "--summary-md",
                str(diff_md),
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
            ],
            transport=httpx.MockTransport(diff_handler),
        )
        == 0
    )
    diff_md_text = diff_md.read_text(encoding="utf-8")
    assert "| Severity | Domain | Rule | Location | Message |" in diff_md_text
    assert "| low | quality |" in diff_md_text
    assert "Suppressed bucket finding" not in diff_md_text
    _ = capsys.readouterr()

    # pr-review subcommand defaults to dry_run=True; --post sets dry_run=False
    seen_pr: list[dict] = []

    def pr_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/agent-tasks/t-1/pr-review"
        body = json.loads(request.content.decode("utf-8"))
        seen_pr.append(body)
        return httpx.Response(
            200,
            json={
                "dry_run": body["dry_run"],
                "posted": not body["dry_run"],
                "inline_comments_count": 1,
                "commit_status": "failure",
            },
        )

    assert (
        shadowlens_cli.main(
            [
                "pr-review",
                "--task-id",
                "t-1",
                "--provider",
                "github",
                "--repo",
                "org/repo",
                "--pr",
                "12",
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
            ],
            transport=httpx.MockTransport(pr_handler),
        )
        == 0
    )
    assert seen_pr[-1]["dry_run"] is True
    assert seen_pr[-1]["only_new"] is True
    assert seen_pr[-1]["post_commit_status"] is False

    assert (
        shadowlens_cli.main(
            [
                "pr-review",
                "--task-id",
                "t-1",
                "--provider",
                "github",
                "--repo",
                "org/repo",
                "--pr",
                "12",
                "--commit-sha",
                "b" * 40,
                "--post",
                "--all-active",
                "--post-status",
                "--json",
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
            ],
            transport=httpx.MockTransport(pr_handler),
        )
        == 0
    )
    assert seen_pr[-1]["dry_run"] is False
    assert seen_pr[-1]["only_new"] is False
    assert seen_pr[-1]["post_commit_status"] is True
    out = capsys.readouterr()
    assert raw_token not in out.out and raw_token not in out.err


# ---------------------------------------------------------------------------
# FastAPI automation endpoints integration tests
# ---------------------------------------------------------------------------


@pytest.fixture
async def v24_api_env(tmp_path, monkeypatch):
    monkeypatch.setenv("SHADOWLENS_ALERT_CHANNELS_DIR", str(tmp_path / "alert_channels"))
    monkeypatch.setenv("SHADOWLENS_AUTOMATION_META_DIR", str(tmp_path / "automation_meta"))
    monkeypatch.setattr(outbound_notify.socket, "getaddrinfo", _public_resolver)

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
    proj_a = Project(
        id=str(uuid4()),
        name="Project A",
        source_type="repository",
        repository_url="https://github.com/org/repo-a",
        repository_type="github",
        owner_id=owner.id,
    )
    proj_b = Project(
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
                viewer,
                outsider,
                proj_a,
                proj_b,
                ProjectMember(
                    id=str(uuid4()), project_id=proj_a.id, user_id=viewer.id, role="viewer"
                ),
            ]
        )
        await db.commit()

    user_holder = {"user": owner}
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
        return user_holder["user"]

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[deps.get_current_user] = override_user

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        yield {
            "client": client,
            "sf": session_factory,
            "owner": owner,
            "viewer": viewer,
            "outsider": outsider,
            "proj_a": proj_a,
            "proj_b": proj_b,
            "user_holder": user_holder,
            "dispatched": dispatched,
        }
    await engine.dispose()


@pytest.mark.asyncio
async def test_webhook_and_schedule_audit_domain_propagation_and_cleanup(v24_api_env):
    client: httpx.AsyncClient = v24_api_env["client"]
    sf = v24_api_env["sf"]
    proj = v24_api_env["proj_a"]
    secret = "whsec_v24_domain_test_1234"

    wh_res = await client.post(
        f"/api/v1/projects/{proj.id}/webhooks",
        json={
            "provider": "github",
            "name": "Quality PR",
            "secret": secret,
            "audit_domain": "quality",
        },
    )
    assert wh_res.status_code == 201
    wh = wh_res.json()
    assert wh["audit_domain"] == "quality"

    pr_body = json.dumps(
        {
            "action": "opened",
            "pull_request": {
                "number": 9,
                "base": {"ref": "main"},
                "head": {"ref": "feat/q", "sha": "c" * 40},
            },
            "repository": {"full_name": "org/repo-a"},
        }
    ).encode("utf-8")
    hook_res = await client.post(
        f"/api/v1/webhooks/github/{proj.id}",
        content=pr_body,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": _gh_sig(secret, pr_body),
        },
    )
    assert hook_res.status_code == 202
    task_id = hook_res.json()["task_id"]
    async with sf() as db:
        task = await db.get(AgentTask, task_id)
        assert task is not None and task.audit_plan == {"audit_domain": "quality"}

    assert (
        await client.patch(
            f"/api/v1/projects/{proj.id}/webhooks/{wh['id']}",
            json={"audit_domain": "all"},
        )
    ).json()["audit_domain"] == "all"
    assert (await client.delete(f"/api/v1/projects/{proj.id}/webhooks/{wh['id']}")).status_code == 200
    assert get_automation_domain(proj.id, "webhooks", wh["id"]) == "security"

    # Schedule audit_domain propagation on run-now and tick_due_schedules
    sc_res = await client.post(
        f"/api/v1/projects/{proj.id}/schedules",
        json={
            "name": "Perf Nightly",
            "cron_expr": "0 3 * * *",
            "audit_domain": "performance",
        },
    )
    assert sc_res.status_code == 201
    sched = sc_res.json()
    assert sched["audit_domain"] == "performance"

    run_res = await client.post(f"/api/v1/projects/{proj.id}/schedules/{sched['id']}/run-now")
    assert run_res.status_code == 202
    run_task_id = run_res.json()["task_id"]
    async with sf() as db:
        run_task = await db.get(AgentTask, run_task_id)
        assert run_task is not None and run_task.audit_plan == {"audit_domain": "performance"}
        row = await db.get(ProjectSchedule, sched["id"])
        assert row is not None
        row.next_run_at = datetime.now(UTC) - timedelta(minutes=1)
        await db.commit()

    tick_tasks: list[str] = []

    async def capture(tid: str) -> None:
        tick_tasks.append(tid)

    tick_res = await tick_due_schedules(sf, now=datetime.now(UTC), dispatcher=capture)
    assert tick_res["triggered"] == 1
    async with sf() as db:
        tick_task = await db.get(AgentTask, tick_tasks[0])
        assert tick_task is not None and tick_task.audit_plan == {"audit_domain": "performance"}

    assert (await client.delete(f"/api/v1/projects/{proj.id}/schedules/{sched['id']}")).status_code == 200
    assert get_automation_domain(proj.id, "schedules", sched["id"]) == "security"


@pytest.mark.asyncio
async def test_alert_channel_endpoints_rbac_ssrf_and_pr_review_endpoint(v24_api_env, monkeypatch):
    client: httpx.AsyncClient = v24_api_env["client"]
    sf = v24_api_env["sf"]
    proj_a = v24_api_env["proj_a"]
    proj_b = v24_api_env["proj_b"]
    owner = v24_api_env["owner"]
    viewer = v24_api_env["viewer"]
    outsider = v24_api_env["outsider"]
    holder = v24_api_env["user_holder"]

    # Alert channel SSRF rejection
    bad_res = await client.post(
        f"/api/v1/projects/{proj_a.id}/alert-channels",
        json={
            "name": "SSRF",
            "provider": "generic",
            "url": "https://100.64.0.1/internal",
        },
    )
    assert bad_res.status_code == 400

    ch_secret = "alert_api_secret_123456"
    create_res = await client.post(
        f"/api/v1/projects/{proj_a.id}/alert-channels",
        json={
            "name": "Ding",
            "provider": "dingtalk",
            "url": "https://oapi.dingtalk.com/robot/send?access_token=api_dt_secret",
            "secret": ch_secret,
            "events": ["audit_completed"],
            "domains": ["security"],
            "min_severity": "high",
        },
    )
    assert create_res.status_code == 201
    ch = create_res.json()
    assert ch_secret not in create_res.text
    assert "api_dt_secret" not in create_res.text

    # RBAC checks
    holder["user"] = outsider
    assert (await client.get(f"/api/v1/projects/{proj_a.id}/alert-channels")).status_code == 403
    holder["user"] = viewer
    assert (await client.get(f"/api/v1/projects/{proj_a.id}/alert-channels")).status_code == 200
    assert (
        await client.post(f"/api/v1/projects/{proj_a.id}/alert-channels/{ch['id']}/test")
    ).status_code == 403
    assert (
        await client.delete(f"/api/v1/projects/{proj_a.id}/alert-channels/{ch['id']}")
    ).status_code == 403

    # Owner tests channel delivery
    holder["user"] = owner

    async def fake_send(channel, summary, *, event="audit_completed", project_id=None, **_kw):
        return {
            "channel_id": channel["id"],
            "provider": channel["provider"],
            "sent": True,
            "status_code": 200,
            "url_masked": "https://oapi.dingtalk.com/robot/send?access_token=***",
            "error": None,
        }

    monkeypatch.setattr(automation, "send_alert_channel", fake_send)
    test_res = await client.post(f"/api/v1/projects/{proj_a.id}/alert-channels/{ch['id']}/test")
    assert test_res.status_code == 200 and test_res.json()["sent"] is True

    # PATCH SSRF rejection + delete
    assert (
        await client.patch(
            f"/api/v1/projects/{proj_a.id}/alert-channels/{ch['id']}",
            json={"url": "http://hooks.slack.com/services/a/b/c"},
        )
    ).status_code == 400
    assert (
        await client.delete(f"/api/v1/projects/{proj_a.id}/alert-channels/{ch['id']}")
    ).status_code == 200

    # PR review endpoint: seed task, baseline task (other project), finding
    t_id = str(uuid4())
    other_t_id = str(uuid4())
    async with sf() as db:
        db.add_all(
            [
                AgentTask(
                    id=t_id,
                    project_id=proj_a.id,
                    name="PR Task",
                    engine_version="v2",
                    status="completed",
                    commit_sha="d" * 40,
                    created_by=owner.id,
                ),
                AgentTask(
                    id=other_t_id,
                    project_id=proj_b.id,
                    name="Other Project Task",
                    engine_version="v2",
                    status="completed",
                    created_by=owner.id,
                ),
                AgentFinding(
                    id=str(uuid4()),
                    task_id=t_id,
                    vulnerability_type="sql_injection",
                    severity="high",
                    title="SQLi",
                    file_path="app/db.py",
                    line_start=4,
                    fix_code="--- a/app/db.py\n+++ b/app/db.py\n@@ -4,1 +4,1 @@\n-bad\n+good\n",
                    status="new",
                ),
                AgentFinding(
                    id=str(uuid4()),
                    task_id=t_id,
                    vulnerability_type="xss",
                    severity="critical",
                    title="FP XSS",
                    file_path="app/web.py",
                    line_start=2,
                    status="false_positive",
                ),
            ]
        )
        await db.commit()

    # Viewer can run dry_run preview without token
    holder["user"] = viewer
    preview_res = await client.post(
        f"/api/v1/agent-tasks/{t_id}/pr-review",
        json={"provider": "github", "repo": "org/repo-a", "pr_number": 5, "dry_run": True},
    )
    assert preview_res.status_code == 200
    preview = preview_res.json()
    assert preview["dry_run"] is True
    assert preview["inline_comments_count"] == 1
    assert "```suggestion" in preview["requests"][0]["json"]["comments"][0]["body"]

    # Viewer cannot post live review
    assert (
        await client.post(
            f"/api/v1/agent-tasks/{t_id}/pr-review",
            json={"provider": "github", "repo": "org/repo-a", "pr_number": 5, "dry_run": False},
        )
    ).status_code == 403

    # Cross-project baseline rejected with 404
    holder["user"] = owner
    assert (
        await client.post(
            f"/api/v1/agent-tasks/{t_id}/pr-review",
            json={
                "provider": "github",
                "repo": "org/repo-a",
                "pr_number": 5,
                "dry_run": True,
                "baseline_task_id": other_t_id,
            },
        )
    ).status_code == 404

    # Live review without any token -> 400
    assert (
        await client.post(
            f"/api/v1/agent-tasks/{t_id}/pr-review",
            json={"provider": "github", "repo": "org/repo-a", "pr_number": 5, "dry_run": False},
        )
    ).status_code == 400

    # Resolves token from UserConfig.other_config via repository_token
    user_gh_token = "ghp_fromUserConfigToken12345"
    async with sf() as db:
        enc_other = encrypt_config({"githubToken": user_gh_token}, SENSITIVE_OTHER_FIELDS)
        db.add(UserConfig(user_id=owner.id, other_config=json.dumps(enc_other)))
        await db.commit()

    captured_tokens: list[str] = []

    async def fake_publish(plan, **kwargs):
        captured_tokens.append(kwargs["token"])
        return {
            "dry_run": False,
            "posted": True,
            "provider": kwargs["provider"],
            "repo": kwargs["repo"],
            "pr_number": kwargs["pr_number"],
            "inline_comments_count": len(plan["inline_comments"]),
            "commit_status": plan["commit_status"],
        }

    monkeypatch.setattr(automation, "publish_pr_review", fake_publish)
    live_res = await client.post(
        f"/api/v1/agent-tasks/{t_id}/pr-review",
        json={"provider": "github", "repo": "org/repo-a", "pr_number": 5, "dry_run": False},
    )
    assert live_res.status_code == 200
    assert captured_tokens[-1] == user_gh_token
    assert user_gh_token not in live_res.text

    # Prefers ProjectWebhook.encrypted_pr_token over UserConfig
    wh_pr_token = "ghp_fromProjectWebhookToken678"
    async with sf() as db:
        db.add(
            ProjectWebhook(
                id=str(uuid4()),
                project_id=proj_a.id,
                provider="github",
                name="Token Hook",
                encrypted_secret=encrypt_sensitive_data("whsec_hook_secret_12345"),
                encrypted_pr_token=encrypt_sensitive_data(wh_pr_token),
                enabled=True,
                created_by=owner.id,
            )
        )
        await db.commit()

    live_res2 = await client.post(
        f"/api/v1/agent-tasks/{t_id}/pr-review",
        json={"provider": "github", "repo": "org/repo-a", "pr_number": 5, "dry_run": False},
    )
    assert live_res2.status_code == 200
    assert captured_tokens[-1] == wh_pr_token
    assert wh_pr_token not in live_res2.text
    assert Path(os.environ["SHADOWLENS_ALERT_CHANNELS_DIR"]).exists()

    # Keep pr_review_service imported for direct check of no-token live error
    with pytest.raises(ValueError):
        await pr_review_service.publish_pr_review(
            build_pr_review_plan([]),
            provider="github",
            repo="org/repo-a",
            pr_number=5,
            token=None,
            dry_run=False,
            resolver=_public_resolver,
        )
