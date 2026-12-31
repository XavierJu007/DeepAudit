"""Tests for v28 PR audit renderer, CLI pr-audit subcommand, and triage-memory CRUD API."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import httpx
import pytest
import yaml
from fastapi import FastAPI
from sqlalchemy import event
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

# isort: split
from app.api.v1.api import api_router
from app.cli import shadowlens_cli
from app.core.security import create_access_token
from app.db.base import Base
from app.db.session import get_db
from app.models import Project, ProjectMember, User
from app.services.audit_engine.project_security_memory import (
    ProjectSecurityMemory,
    count_triage_memory,
    delete_triage_memory_entry,
    list_triage_memory,
)
from app.services.pr_audit_renderer import (
    build_pr_annotations,
    evaluate_pr_gate,
    render_pr_markdown,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
PR_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "shadowlens-pr-audit.example.yml"
DOCKER_PUBLISH_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "docker-publish.yml"
COMPOSE_PATH = REPO_ROOT / "docker-compose.yml"

SECRET_BEARER = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.sig_super_secret"
SECRET_OPENAI = "sk-proj-supersecret9876543210abcdef"
SECRET_GH = "ghp_supersecretTOKEN1234567890"
SECRET_COOKIE = "session_super_secret_cookie_val"
SECRET_API_KEY = "ak_live_verysecretvalue999"


def _sample_findings() -> list[dict]:
    return [
        {
            "id": "f-crit",
            "severity": "critical",
            "cwe_id": "CWE-89",
            "title": f"SQL injection leaking {SECRET_OPENAI}",
            "description": f"Unsanitized input reaches SQL with api_key={SECRET_API_KEY}",
            "file_path": "app/db.py",
            "line_start": 10,
            "line_end": 14,
            "fix_diff": (
                "--- a/app/db.py\n"
                "+++ b/app/db.py\n"
                "@@ -10,2 +10,2 @@\n"
                f'-cur.execute(f"SELECT * FROM t WHERE k=\'{SECRET_OPENAI}\'")\n'
                '+cur.execute("SELECT * FROM t WHERE k=%s", (key,))\n'
                "# note with ``` triple backticks\n"
            ),
            "curl_command": (
                f'curl -H "Authorization: Bearer {SECRET_BEARER}" '
                f'-H "Cookie: sid={SECRET_COOKIE}" '
                f'"https://example.test/search?token={SECRET_GH}"'
            ),
        },
        {
            "id": "f-high",
            "candidate_id": "CAND-2",
            "severity": "high",
            "vulnerability_type": "xss",
            "title": "Reflected XSS",
            "file_path": "app/views.py",
            "line_start": 25,
            "fix_code": "--- a/app/views.py\n+++ b/app/views.py\n@@ -25,1 +25,1 @@\n-return html\n+return escape(html)\n",
        },
        {
            "id": "f-med",
            "severity": "medium",
            "vulnerability_type": "open_redirect",
            "title": "Open redirect",
            "file_path": "app/auth.py",
            "line_start": 7,
            "finding_metadata": {
                "patch_verification": {
                    "patch_status": "patch_apply_error",
                    "summary_excerpt": f"Failed to apply patch token={SECRET_GH}",
                }
            },
        },
        {
            "id": "f-low",
            "severity": "low",
            "title": "Minor header note",
            "file_path": "app/headers.py",
            "line_start": 3,
        },
        {
            "id": "f-suppressed",
            "severity": "critical",
            "title": "Suppressed finding should be ignored",
            "file_path": "app/ignored.py",
            "line_start": 1,
            "status": "false_positive",
        },
        {
            "id": "f-rejected",
            "severity": "critical",
            "title": "Rejected critic finding",
            "file_path": "app/ignored2.py",
            "line_start": 1,
            "critic_verdict": "rejected_fp",
        },
    ]


def _assert_no_secrets(text: str) -> None:
    for secret in (SECRET_BEARER, SECRET_OPENAI, SECRET_GH, SECRET_COOKIE, SECRET_API_KEY):
        assert secret not in text, f"Raw secret leaked in output: {secret!r}"


# ============ PR Audit Renderer Tests ============


def test_evaluate_pr_gate_thresholds_and_suppressions():
    findings = _sample_findings()

    assert evaluate_pr_gate(findings, fail_on="none") == {
        "passed": True,
        "verdict": "PASS",
        "fail_on": "none",
        "max_count": 0,
        "threshold_severities": [],
        "evaluated_count": 4,
        "suppressed_count": 2,
        "blocking_count": 0,
        "severity_counts": {"critical": 1, "high": 1, "medium": 1, "low": 1, "info": 0},
    }

    crit_gate = evaluate_pr_gate(findings, fail_on="critical")
    assert crit_gate["passed"] is False
    assert crit_gate["verdict"] == "FAIL"
    assert crit_gate["blocking_count"] == 1

    high_gate = evaluate_pr_gate(findings, fail_on="high")
    assert high_gate["passed"] is False
    assert high_gate["blocking_count"] == 2

    med_gate = evaluate_pr_gate(findings, fail_on="medium")
    assert med_gate["blocking_count"] == 3

    low_gate = evaluate_pr_gate(findings, fail_on="low")
    assert low_gate["blocking_count"] == 4

    only_low = [{"severity": "low", "title": "note"}]
    assert evaluate_pr_gate(only_low, fail_on="medium")["passed"] is True
    assert evaluate_pr_gate(only_low, fail_on="low")["passed"] is False
    assert evaluate_pr_gate(findings, fail_on="critical,high")["blocking_count"] == 2

    with pytest.raises(ValueError):
        evaluate_pr_gate(findings, fail_on="severe")
    with pytest.raises(ValueError):
        evaluate_pr_gate(findings, fail_on="none,high")
    with pytest.raises(ValueError):
        evaluate_pr_gate(findings, fail_on="high", max_count=-1)
    with pytest.raises(ValueError):
        evaluate_pr_gate(findings, fail_on="high", max_count=True)


def test_evaluate_pr_gate_and_cli_max_count(tmp_path, capsys):
    findings = _sample_findings()
    # blocking_count=2 for fail_on="high" (1 critical + 1 high; suppressed/rejected excluded)
    assert evaluate_pr_gate(findings, fail_on="high", max_count=0)["passed"] is False
    assert evaluate_pr_gate(findings, fail_on="high", max_count=1)["passed"] is False
    eq_gate = evaluate_pr_gate(findings, fail_on="high", max_count=2)
    assert eq_gate["passed"] is True
    assert eq_gate["verdict"] == "PASS"
    assert eq_gate["blocking_count"] == 2
    assert eq_gate["max_count"] == 2

    md_ok = render_pr_markdown(findings, fail_on="high", max_count=2)
    assert "## ShadowLens PR Audit: PASS" in md_ok
    assert "blocking: `2`, max: `2`" in md_ok
    md_fail = render_pr_markdown(findings, fail_on="high", max_count=1)
    assert "## ShadowLens PR Audit: FAIL" in md_fail
    assert "blocking: `2`, max: `1`" in md_fail

    findings_file = tmp_path / "findings.json"
    findings_file.write_text(json.dumps(findings), encoding="utf-8")

    assert (
        shadowlens_cli.main(
            [
                "pr-audit",
                "--findings-json",
                str(findings_file),
                "--fail-on",
                "high",
                "--max-count",
                "2",
                "--json",
            ]
        )
        == 0
    )
    ok_payload = json.loads(capsys.readouterr().out)
    assert ok_payload["passed"] is True
    assert ok_payload["max_count"] == 2
    assert ok_payload["blocking_count"] == 2

    assert (
        shadowlens_cli.main(
            [
                "pr-audit",
                "--findings-json",
                str(findings_file),
                "--fail-on",
                "high",
                "--max-count",
                "1",
                "--json",
            ]
        )
        == 2
    )
    fail_payload = json.loads(capsys.readouterr().out)
    assert fail_payload["passed"] is False
    assert fail_payload["max_count"] == 1

    assert (
        shadowlens_cli.main(
            [
                "pr-audit",
                "--findings-json",
                str(findings_file),
                "--fail-on",
                "high",
                "--max-count",
                "-1",
            ]
        )
        == 1
    )
    assert "--max-count" in capsys.readouterr().err


def test_render_pr_markdown_badges_diffs_redaction_and_determinism():
    findings = _sample_findings()
    pv = {
        "f-crit": {"patch_status": "patch_verified", "summary_excerpt": "PoC blocked & tests OK"},
        "CAND-2": {"patch_status": "patch_failed", "summary_excerpt": "Exploit still reproduces"},
    }

    md_a = render_pr_markdown(
        findings,
        patch_verification=pv,
        base_ref="main",
        head_ref="feat/v28",
        changed_files=["app/db.py", "app/views.py", "app/auth.py"],
        fail_on="high",
    )
    md_b = render_pr_markdown(
        list(reversed(findings)),
        patch_verification=pv,
        base_ref="main",
        head_ref="feat/v28",
        changed_files=["app/db.py", "app/views.py", "app/auth.py"],
        fail_on="high",
    )
    assert md_a == md_b
    _assert_no_secrets(md_a)
    assert "## ShadowLens PR Audit: FAIL" in md_a
    assert "- **Changed Files**: `3`" in md_a
    assert "`main` → `feat/v28`" in md_a
    assert "patch_verified" in md_a
    assert "patch_failed" in md_a
    assert "patch_apply_error" in md_a
    assert "<details>" in md_a
    assert "<summary>Suggested Patch (patch_verified)</summary>" in md_a
    assert "````diff" in md_a  # expanded fence because diff contains triple backticks
    assert "<summary>Redacted cURL PoC</summary>" in md_a
    assert "[REDACTED]" in md_a
    assert "Suppressed finding should be ignored" not in md_a
    assert "Rejected critic finding" not in md_a

    # Passing verdict with no blocking severities
    md_pass = render_pr_markdown(
        [{"severity": "low", "title": "info note", "file_path": "a.py", "line_start": 1}],
        changed_files=1,
        fail_on="high",
    )
    assert "## ShadowLens PR Audit: PASS" in md_pass
    assert "- **Changed Files**: `1`" in md_pass


def test_build_pr_annotations_cap_levels_and_safe_paths():
    findings = _sample_findings() + [
        {"severity": "high", "title": "Traversal path", "file_path": "../etc/passwd", "line_start": 1},
        {"severity": "high", "title": "Absolute path", "file_path": "/etc/passwd", "line_start": 1},
    ]
    annotations = build_pr_annotations(findings, max_annotations=3)
    assert len(annotations) == 3
    for ann in annotations:
        assert set(ann.keys()) == {
            "path",
            "start_line",
            "end_line",
            "annotation_level",
            "title",
            "message",
        }
    assert annotations[0]["path"] == "app/db.py"
    assert annotations[0]["start_line"] == 10
    assert annotations[0]["end_line"] == 14
    assert annotations[0]["annotation_level"] == "failure"
    assert annotations[1]["annotation_level"] == "failure"
    assert annotations[2]["annotation_level"] == "warning"
    _assert_no_secrets(json.dumps(annotations))

    assert build_pr_annotations(findings, max_annotations=0) == []
    all_anns = build_pr_annotations(findings, max_annotations=50)
    assert len(all_anns) == 4  # skips suppressed, rejected, traversal, and absolute paths


# ============ CLI pr-audit Tests ============


def _init_temp_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "ci@example.org"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "CI"], cwd=repo, check=True)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "base"], cwd=repo, check=True, capture_output=True)
    (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    (repo / "extra.py").write_text("y = 3\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py", "extra.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "head"], cwd=repo, check=True, capture_output=True)


def test_cli_pr_audit_real_git_outputs_exit_codes_and_help(tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        shadowlens_cli.main(["pr-audit", "--help"])
    assert exc.value.code == 0
    assert "shadowlens pr-audit" in capsys.readouterr().out

    repo = tmp_path / "repo"
    _init_temp_git_repo(repo)
    findings_file = tmp_path / "findings.json"
    findings_file.write_text(
        json.dumps(
            {
                "findings": _sample_findings(),
                "patch_verification": {
                    "f-crit": {"patch_status": "patch_verified"},
                    "CAND-2": {"patch_status": "patch_failed"},
                },
            }
        ),
        encoding="utf-8",
    )
    md_out = tmp_path / "pr.md"
    ann_out = tmp_path / "annotations.json"
    sarif_out = tmp_path / "pr.sarif"

    code_fail = shadowlens_cli.main(
        [
            "pr-audit",
            "--base-ref",
            "HEAD~1",
            "--head-ref",
            "HEAD",
            "--repo",
            str(repo),
            "--findings-json",
            str(findings_file),
            "--markdown-out",
            str(md_out),
            "--annotations-out",
            str(ann_out),
            "--sarif-out",
            str(sarif_out),
            "--fail-on",
            "high",
            "--json",
        ]
    )
    assert code_fail == 2
    stdout = capsys.readouterr().out
    result = json.loads(stdout)
    assert result["verdict"] == "FAIL"
    assert result["changed_files_count"] == 2
    assert result["annotations_count"] == 4
    _assert_no_secrets(stdout)

    md_text = md_out.read_text(encoding="utf-8")
    _assert_no_secrets(md_text)
    assert "- **Changed Files**: `2`" in md_text
    assert "patch_verified" in md_text
    assert "patch_failed" in md_text
    assert "patch_apply_error" in md_text

    ann_text = ann_out.read_text(encoding="utf-8")
    _assert_no_secrets(ann_text)
    assert len(json.loads(ann_text)) == 4

    sarif_text = sarif_out.read_text(encoding="utf-8")
    _assert_no_secrets(sarif_text)
    assert json.loads(sarif_text)["version"] == "2.1.0"

    # Passing threshold -> exit 0
    code_pass = shadowlens_cli.main(
        [
            "pr-audit",
            "--base-ref",
            "HEAD~1",
            "--head-ref",
            "HEAD",
            "--repo",
            str(repo),
            "--findings-json",
            str(findings_file),
            "--fail-on",
            "none",
        ]
    )
    assert code_pass == 0
    assert "ShadowLens PR Audit PASS" in capsys.readouterr().out


def test_cli_pr_audit_validates_git_refs_uses_shell_false_and_blocks_symlinks(
    tmp_path, monkeypatch, capsys
):
    repo = tmp_path / "repo"
    repo.mkdir()
    findings_file = tmp_path / "findings.json"
    findings_file.write_text("[]", encoding="utf-8")

    bad_refs = [
        "--output=/tmp/pwn",
        "-n",
        "main;id",
        "main$(whoami)",
        "main`id`",
        "main|cat",
        "main&echo",
        "main\nHEAD",
        "main..HEAD",
        "main.lock",
        "refs//heads/main",
        "main/",
    ]
    for bad in bad_refs:
        code = shadowlens_cli.main(
            [
                "pr-audit",
                f"--base-ref={bad}",
                "--head-ref",
                "HEAD",
                "--repo",
                str(repo),
                "--findings-json",
                str(findings_file),
            ]
        )
        assert code == 1, f"Expected ref {bad!r} to be rejected"
        assert "Invalid --base-ref" in capsys.readouterr().err

    # Verify subprocess.run invoked with shell=False and '--' sentinel
    captured_calls: list[tuple[list[str], dict]] = []

    def fake_run(cmd, **kwargs):
        captured_calls.append((list(cmd), dict(kwargs)))
        return subprocess.CompletedProcess(cmd, 0, stdout="a.py\n", stderr="")

    monkeypatch.setattr(shadowlens_cli.subprocess, "run", fake_run)
    assert (
        shadowlens_cli.main(
            [
                "pr-audit",
                "--base-ref",
                "origin/main",
                "--head-ref",
                "HEAD~1",
                "--repo",
                str(repo),
                "--findings-json",
                str(findings_file),
            ]
        )
        == 0
    )
    _ = capsys.readouterr()
    assert len(captured_calls) == 1
    cmd, kwargs = captured_calls[0]
    assert kwargs["shell"] is False
    assert cmd[-1] == "--"
    assert cmd[-3:-1] == ["origin/main", "HEAD~1"]

    # Verify symlink-safe output for markdown, annotations, and sarif
    victim = tmp_path / "victim.txt"
    victim.write_text("preserve-me", encoding="utf-8")
    for flag in ("--markdown-out", "--annotations-out", "--sarif-out"):
        link = tmp_path / f"link-{flag.lstrip('-')}"
        link.symlink_to(victim)
        assert (
            shadowlens_cli.main(
                [
                    "pr-audit",
                    "--findings-json",
                    str(findings_file),
                    flag,
                    str(link),
                ]
            )
            == 1
        )
        assert "symlink" in capsys.readouterr().err.lower()
        assert victim.read_text(encoding="utf-8") == "preserve-me"


# ============ Triage Memory Store & API RBAC Tests ============


def test_triage_memory_list_delete_atomic_and_traversal_rejection(tmp_path, monkeypatch):
    mem_dir = tmp_path / "memory"
    monkeypatch.setenv("SHADOWLENS_PROJECT_MEMORY_DIR", str(mem_dir))

    # Non-existent DB: read returns [] and delete returns False without creating file
    assert list_triage_memory("proj-a") == []
    assert delete_triage_memory_entry("proj-a", 1) is False
    assert not (mem_dir / "project_security_memory.sqlite").exists()

    # Traversal / invalid IDs rejected even before DB exists
    for bad_pid in ("", ".", "..", "../proj", "a/b", "a\\b", "a:b", "proj\x00x", " proj"):
        with pytest.raises(ValueError):
            list_triage_memory(bad_pid)
        with pytest.raises(ValueError):
            delete_triage_memory_entry(bad_pid, 1)

    for bad_eid in ("", "../1", "1/2", "1\\2", "..", "0", "-5", "abc", "1;DROP", 0, -1, True):
        with pytest.raises(ValueError):
            delete_triage_memory_entry("proj-a", bad_eid)

    store = ProjectSecurityMemory()
    e1 = store.record_triage_feedback(
        "proj-a",
        {"fingerprint": "fp-1", "cwe_id": "CWE-89", "file_path": "a.py"},
        "false_positive",
        triage_reason="parameterized",
    )
    e2 = store.record_triage_feedback(
        "proj-a",
        {"fingerprint": "fp-2", "cwe_id": "CWE-79", "file_path": "b.py"},
        "confirmed",
        triage_reason="verified",
    )
    e_other = store.record_triage_feedback(
        "proj-b",
        {"fingerprint": "fp-3", "cwe_id": "CWE-22", "file_path": "c.py"},
        "confirmed",
    )

    items_a = list_triage_memory("proj-a")
    assert {item["id"] for item in items_a} == {e1["id"], e2["id"]}

    # Cross-project delete must return False and leave entry intact
    assert delete_triage_memory_entry("proj-a", e_other["id"]) is False
    assert len(list_triage_memory("proj-b")) == 1

    # Exact delete bool + fresh reader confirms persistence
    assert delete_triage_memory_entry("proj-a", str(e1["id"])) is True
    assert delete_triage_memory_entry("proj-a", e1["id"]) is False
    fresh = ProjectSecurityMemory()
    remaining = fresh.list_triage_memory("proj-a")
    assert [item["id"] for item in remaining] == [e2["id"]]


@pytest.fixture
async def triage_api_env(tmp_path, monkeypatch, mock_settings):
    monkeypatch.setattr("app.api.deps.settings", mock_settings)
    monkeypatch.setenv("SHADOWLENS_PROJECT_MEMORY_DIR", str(tmp_path / "mem"))

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def enable_foreign_keys(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")

    sessions = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with sessions() as db:
        for uid, role in (
            ("owner", "member"),
            ("proj_admin", "member"),
            ("member", "member"),
            ("viewer", "member"),
            ("outsider", "member"),
            ("sysadmin", "admin"),
        ):
            db.add(
                User(
                    id=uid,
                    email=f"{uid}@example.org",
                    full_name=uid,
                    hashed_password="unused",
                    role=role,
                    is_superuser=role == "admin",
                    is_active=True,
                )
            )
        db.add_all(
            [
                Project(id="proj-1", name="Project One", owner_id="owner", is_active=True),
                Project(id="proj-2", name="Project Two", owner_id="outsider", is_active=True),
            ]
        )
        await db.flush()
        db.add_all(
            [
                ProjectMember(project_id="proj-1", user_id="proj_admin", role="admin"),
                ProjectMember(project_id="proj-1", user_id="member", role="member"),
                ProjectMember(project_id="proj-1", user_id="viewer", role="viewer"),
            ]
        )
        await db.commit()

    store = ProjectSecurityMemory()
    entry_a = store.record_triage_feedback(
        "proj-1",
        {"fingerprint": "fp-a", "cwe_id": "CWE-89", "file_path": "app.py"},
        "false_positive",
        note=f"Redacted note {SECRET_OPENAI}",
    )
    entry_b = store.record_triage_feedback(
        "proj-1",
        {"fingerprint": "fp-b", "cwe_id": "CWE-79", "file_path": "views.py"},
        "confirmed",
    )
    entry_other = store.record_triage_feedback(
        "proj-2",
        {"fingerprint": "fp-c", "cwe_id": "CWE-22", "file_path": "priv.py"},
        "confirmed",
    )

    async def test_db():
        async with sessions() as db:
            yield db

    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")
    app.dependency_overrides[get_db] = test_db
    tokens = {
        uid: create_access_token(uid)
        for uid in ("owner", "proj_admin", "member", "viewer", "outsider", "sysadmin")
    }
    try:
        yield app, tokens, entry_a, entry_b, entry_other
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_projects_triage_memory_api_rbac_404_and_traversal(triage_api_env):
    app, tokens, entry_a, entry_b, entry_other = triage_api_env
    hdr = lambda u: {"Authorization": f"Bearer {tokens[u]}"}  # noqa: E731

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        # GET allowed for owner, project admin, member, viewer, system_admin
        for user in ("owner", "proj_admin", "member", "viewer", "sysadmin"):
            resp = await client.get("/api/v1/projects/proj-1/triage-memory", headers=hdr(user))
            assert resp.status_code == 200, (user, resp.text)
            body = resp.json()
            assert body["project_id"] == "proj-1"
            assert body["total"] == 2
            assert body["has_more"] is False
            _assert_no_secrets(resp.text)

        # True SQL COUNT(*) total + has_more when limit < count (and with verdict filter)
        limited = await client.get(
            "/api/v1/projects/proj-1/triage-memory?limit=1", headers=hdr("owner")
        )
        assert limited.status_code == 200
        limited_body = limited.json()
        assert len(limited_body["items"]) == 1
        assert limited_body["total"] == 2
        assert limited_body["has_more"] is True

        filtered = await client.get(
            "/api/v1/projects/proj-1/triage-memory?verdict=confirmed&limit=1",
            headers=hdr("owner"),
        )
        assert filtered.status_code == 200
        filtered_body = filtered.json()
        assert len(filtered_body["items"]) == 1
        assert filtered_body["total"] == 1
        assert filtered_body["has_more"] is False

        assert count_triage_memory("proj-1") == 2
        assert count_triage_memory("proj-1", verdict="confirmed") == 1
        assert count_triage_memory("proj-2") == 1
        assert len(list_triage_memory("proj-1", limit=1)) == 1

        # GET denied for outsider, 404 for missing project
        assert (
            await client.get("/api/v1/projects/proj-1/triage-memory", headers=hdr("outsider"))
        ).status_code == 403
        assert (
            await client.get("/api/v1/projects/no-such-proj/triage-memory", headers=hdr("owner"))
        ).status_code == 404

        # DELETE denied for member, viewer, outsider
        for user in ("member", "viewer", "outsider"):
            resp = await client.delete(
                f"/api/v1/projects/proj-1/triage-memory/{entry_a['id']}", headers=hdr(user)
            )
            assert resp.status_code == 403, user

        # DELETE rejects missing project, missing entry, cross-project entry, and traversal/invalid IDs
        assert (
            await client.delete(
                f"/api/v1/projects/no-such-proj/triage-memory/{entry_a['id']}",
                headers=hdr("owner"),
            )
        ).status_code == 404
        assert (
            await client.delete(
                "/api/v1/projects/proj-1/triage-memory/999999", headers=hdr("owner")
            )
        ).status_code == 404
        assert (
            await client.delete(
                f"/api/v1/projects/proj-1/triage-memory/{entry_other['id']}",
                headers=hdr("owner"),
            )
        ).status_code == 404
        for bad_id in ("abc", "-1", "0", "..%5Csecret"):
            resp = await client.delete(
                f"/api/v1/projects/proj-1/triage-memory/{bad_id}", headers=hdr("owner")
            )
            assert resp.status_code == 400, (bad_id, resp.status_code, resp.text)

        # DELETE succeeds for project admin (entry_a) and owner (entry_b)
        del_a = await client.delete(
            f"/api/v1/projects/proj-1/triage-memory/{entry_a['id']}", headers=hdr("proj_admin")
        )
        assert del_a.status_code == 200
        assert del_a.json() == {"deleted": True, "project_id": "proj-1", "entry_id": entry_a["id"]}

        # Repeat delete returns 404
        assert (
            await client.delete(
                f"/api/v1/projects/proj-1/triage-memory/{entry_a['id']}", headers=hdr("owner")
            )
        ).status_code == 404

        del_b = await client.delete(
            f"/api/v1/projects/proj-1/triage-memory/{entry_b['id']}", headers=hdr("owner")
        )
        assert del_b.status_code == 200
        assert del_b.json()["deleted"] is True

        final_list = (
            await client.get("/api/v1/projects/proj-1/triage-memory", headers=hdr("owner"))
        ).json()
        assert final_list["total"] == 0
        # Cross-project entry untouched
        assert len(list_triage_memory("proj-2")) == 1


def test_workflow_invokes_pr_audit_subcommand():
    raw = PR_WORKFLOW_PATH.read_text(encoding="utf-8")
    doc = yaml.safe_load(raw)
    assert isinstance(doc, dict)
    assert "pr-audit" in raw
    assert "--markdown-out shadowlens-pr-comment.md" in raw
    assert "--annotations-out shadowlens-annotations.json" in raw
    assert "--sarif-out shadowlens-pr-audit.sarif" in raw
    assert '--max-count "$MAX_COUNT"' in raw


def test_workflow_neutralizes_untrusted_pr_comment_additions(tmp_path):
    doc = yaml.safe_load(PR_WORKFLOW_PATH.read_text(encoding="utf-8"))
    steps = doc["jobs"]["shadowlens-pr-audit"]["steps"]
    pr_step = next(s for s in steps if s.get("id") == "pr_audit")
    script = pr_step["with"]["script"] if "with" in pr_step else pr_step["run"]
    # Extract the final Python heredoc that appends supplementary sections to shadowlens-pr-comment.md
    py_block = script.split("python3 - <<'PY'\n")[-1].split("\nPY")[0]

    (tmp_path / "shadowlens-pr-comment.md").write_text(
        "<!-- shadowlens-pr-audit-bot -->\n## ShadowLens PR Audit: FAIL\n",
        encoding="utf-8",
    )
    (tmp_path / "shadowlens-task.json").write_text(
        json.dumps(
            {
                "id": "t1`<script>alert(1)</script>",
                "status": "completed",
                "repo_stats": {
                    "high_risk_flows": [
                        "<img src=x onerror=alert(1)> ![track](https://evil.test/px) ```end"
                    ],
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "shadowlens-diff.json").write_text(
        json.dumps({"summary": {"new_count": 1, "fixed_count": 0, "persistent_count": 0}}),
        encoding="utf-8",
    )
    (tmp_path / "shadowlens-diff-summary.md").write_text(
        "## Diff\n</details><script>alert(2)</script>\n[evil](https://evil.test)\n```",
        encoding="utf-8",
    )

    proc = subprocess.run(
        ["python3", "-c", py_block],
        cwd=tmp_path,
        env={"GATE_STATUS": "FAIL", "FAIL_ON": "high", "MAX_COUNT": "1"},
        check=True,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
    rendered = (tmp_path / "shadowlens-pr-comment.md").read_text(encoding="utf-8")
    assert rendered.startswith("<!-- shadowlens-pr-audit-bot -->")
    assert "<script>" not in rendered
    assert "<img " not in rendered
    assert rendered.count("</details>") == 1
    assert "````text" in rendered
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered
    assert "&lt;img src=x onerror=alert(1)&gt;" in rendered
    assert "&lt;/details&gt;&lt;script&gt;alert(2)&lt;/script&gt;" in rendered


def test_compose_and_docker_publish_hardening():
    compose = yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))
    assert compose["services"]["backend"]["ports"] == ["127.0.0.1:8000:8000"]
    assert "SECRET_KEY:-" in COMPOSE_PATH.read_text(encoding="utf-8")
    assert "docker-compose.prod*.yml" in COMPOSE_PATH.read_text(encoding="utf-8")

    publish = yaml.safe_load(DOCKER_PUBLISH_WORKFLOW_PATH.read_text(encoding="utf-8"))
    steps = publish["jobs"]["build-and-push"]["steps"]
    meta_step = next(s for s in steps if s.get("id") == "meta")
    meta_run = meta_step["run"]
    assert "^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$" in meta_run
    assert meta_run.index("grep -Eq") < meta_run.index('echo "tag=$TAG"')

    def run_meta(tag_value: str) -> subprocess.CompletedProcess[str]:
        out_file = Path("/dev/null")
        return subprocess.run(
            ["bash", "-e", "-c", meta_run],
            env={
                "EVENT_NAME": "workflow_dispatch",
                "REPO_OWNER": "ExampleOrg",
                "REF_NAME": "v1.0.0",
                "INPUT_TAG": tag_value,
                "GITHUB_OUTPUT": str(out_file),
            },
            capture_output=True,
            text=True,
        )

    for valid in ("latest", "v4.0.5", "_rc.1-test", "a" * 128):
        assert run_meta(valid).returncode == 0, valid
    for invalid in (
        "v1\nfoo=bar",
        "v1\n",
        "v1\r",
        ".hidden",
        "-dash",
        "a/b",
        "a:b",
        "a b",
        "a" * 129,
    ):
        assert run_meta(invalid).returncode != 0, repr(invalid)
