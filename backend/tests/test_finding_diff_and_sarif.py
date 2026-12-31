"""Unit tests for structural finding diffing, SARIF 2.1.0 export, and CI gate CLI."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.endpoints import agent_tasks as agent_tasks_endpoint
from app.api.v1.endpoints import tasks as tasks_endpoint
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    CriticVerdict,
    FindingStatus,
    VerificationTier,
)
from app.models.audit import AuditIssue, AuditTask
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.services.finding_diff import (
    compute_finding_fingerprint,
    compute_task_diff,
    normalize_agent_finding,
    normalize_audit_issue,
)
from app.services.sarif_export import export_task_sarif

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_GATE_SCRIPT = REPO_ROOT / "scripts" / "shadowlens_ci_gate.py"


def _synthetic_secrets() -> dict[str, str]:
    # Build synthetic credentials dynamically so static scanners do not flag test fixtures.
    return {
        "aws": "AKIA" + "1234567890ABCDEF",
        "openai": "sk-" + "projSyntheticTestToken9876543210",
        "bearer": "Bearer " + "synthetic.jwt.tokenvalue12345",
        "private_key": (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEASyntheticKeyBody\n"
            "-----END RSA PRIVATE KEY-----"
        ),
        "password_val": "SuperSecretPass!42",
        "url_pass": "dbpass98765",
    }


class TestFindingFingerprintAndDiff:
    def test_fingerprint_ignores_line_shifts_comments_whitespace_and_path_prefix(self):
        base = {
            "file_path": "./src\\app/auth.py",
            "vulnerability_type": "SQL Injection",
            "cwe_id": "CWE-89",
            "line_start": 12,
            "line_end": 12,
            "code_snippet": "12: cursor.execute(f'SELECT * FROM users WHERE id={uid}')  # user input",
        }
        shifted = {
            "file_path": "/workspace/SRC/app//auth.py",
            "vulnerability_type": "sql_injection",
            "cwe_id": "89",
            "line_start": 94,
            "line_end": 95,
            "code_snippet": (
                "  94 | cursor.execute(f'SELECT * FROM users WHERE id={uid}') // moved\n"
                "  /* harmless comment */"
            ),
        }
        assert compute_finding_fingerprint(base) == compute_finding_fingerprint(shifted)
        assert len(compute_finding_fingerprint(base)) == 32

    def test_fingerprint_distinguishes_file_category_and_sink(self):
        ref = {
            "file_path": "app/db.py",
            "category": "sql_injection",
            "cwe_id": "CWE-89",
            "code_snippet": "cursor.execute(query)",
        }
        diff_file = {**ref, "file_path": "app/admin.py"}
        diff_category = {**ref, "category": "command_injection"}
        diff_cwe = {**ref, "cwe_id": "CWE-78"}
        diff_sink = {**ref, "code_snippet": "subprocess.run(query, shell=True)"}

        ref_fp = compute_finding_fingerprint(ref)
        assert compute_finding_fingerprint(diff_file) != ref_fp
        assert compute_finding_fingerprint(diff_category) != ref_fp
        assert compute_finding_fingerprint(diff_cwe) != ref_fp
        assert compute_finding_fingerprint(diff_sink) != ref_fp

    def test_fingerprint_falls_back_to_title_when_snippet_empty_or_comment_only(self):
        empty_snip = {
            "file_path": "app/a.py",
            "category": "auth_bypass",
            "code_snippet": "",
            "title": "Missing Admin Check",
        }
        comment_only = {
            "file_path": "app/a.py",
            "category": "auth_bypass",
            "code_snippet": "# TODO fix later",
            "title": "  missing   admin check ",
        }
        assert compute_finding_fingerprint(empty_snip) == compute_finding_fingerprint(comment_only)

    def test_normalize_real_orm_models_and_redact_secrets(self):
        secrets = _synthetic_secrets()
        audit_issue = AuditIssue(
            id="iss-1",
            task_id="task-1",
            file_path="./api\\views.py",
            line_number=42,
            line_end=44,
            issue_type="hardcoded_secret",
            severity="HIGH",
            title=f"Hardcoded key {secrets['aws']}",
            code_snippet=f"password = '{secrets['password_val']}'",
            status="open",
            grounding_status="grounded",
        )
        norm_audit = normalize_audit_issue(audit_issue)
        expected_keys = {
            "id",
            "fingerprint",
            "title",
            "severity",
            "category",
            "cwe_id",
            "file_path",
            "line_start",
            "line_end",
            "status",
            "grounding_status",
            "critic_verdict",
            "code_snippet",
            "issue_domain",
        }
        assert set(norm_audit.keys()) == expected_keys
        assert norm_audit["file_path"] == "api/views.py"
        assert norm_audit["severity"] == "high"
        assert secrets["aws"] not in norm_audit["title"]
        assert secrets["password_val"] not in (norm_audit["code_snippet"] or "")
        assert norm_audit["fingerprint"] == compute_finding_fingerprint(norm_audit)

        agent_finding = AgentFinding(
            id="fnd-1",
            task_id="at-1",
            vulnerability_type="sql_injection",
            severity="CRITICAL",
            title=f"SQLi with {secrets['openai']}",
            file_path="src/db.py",
            line_start=10,
            line_end=11,
            cwe_id="CWE-89",
            status="confirmed",
            critic_verdict=CriticVerdict.ACCEPTED,
            code_snippet=f"Authorization: {secrets['bearer']}",
            finding_metadata={"grounding_status": "grounded", "reachability": "external_proven"},
        )
        norm_agent = normalize_agent_finding(agent_finding)
        assert set(norm_agent.keys()) == expected_keys
        assert norm_agent["grounding_status"] == "grounded"
        assert norm_agent["critic_verdict"] == "accepted"
        assert secrets["openai"] not in norm_agent["title"]
        assert "synthetic.jwt.tokenvalue12345" not in (norm_agent["code_snippet"] or "")
        assert norm_agent["fingerprint"] == compute_finding_fingerprint(norm_agent)

    def test_compute_task_diff_multiset_matching_and_line_shifts(self):
        baseline = [
            normalize_agent_finding(
                {
                    "id": "b1",
                    "vulnerability_type": "sql_injection",
                    "severity": "high",
                    "file_path": "app/db.py",
                    "line_start": 10,
                    "code_snippet": "cursor.execute(sql)",
                }
            ),
            normalize_agent_finding(
                {
                    "id": "b2",
                    "vulnerability_type": "sql_injection",
                    "severity": "high",
                    "file_path": "app/db.py",
                    "line_start": 20,
                    "code_snippet": "cursor.execute(sql)",
                }
            ),
            normalize_agent_finding(
                {
                    "id": "b3",
                    "vulnerability_type": "xss",
                    "severity": "medium",
                    "file_path": "app/ui.py",
                    "line_start": 5,
                    "code_snippet": "render(raw_html)",
                }
            ),
        ]
        current = [
            normalize_agent_finding(
                {
                    "id": "c1",
                    "vulnerability_type": "sql_injection",
                    "severity": "high",
                    "file_path": "app/db.py",
                    "line_start": 40,
                    "code_snippet": "cursor.execute(sql)  # shifted",
                }
            ),
            normalize_agent_finding(
                {
                    "id": "c2",
                    "vulnerability_type": "sql_injection",
                    "severity": "high",
                    "file_path": "app/db.py",
                    "line_start": 60,
                    "code_snippet": "cursor.execute(sql)",
                }
            ),
            normalize_agent_finding(
                {
                    "id": "c3",
                    "vulnerability_type": "sql_injection",
                    "severity": "high",
                    "file_path": "app/db.py",
                    "line_start": 80,
                    "code_snippet": "cursor.execute(sql)",
                }
            ),
            normalize_agent_finding(
                {
                    "id": "c4",
                    "vulnerability_type": "ssrf",
                    "severity": "critical",
                    "file_path": "app/fetch.py",
                    "line_start": 12,
                    "code_snippet": "requests.get(url)",
                }
            ),
        ]

        diff = compute_task_diff(
            baseline,
            current,
            baseline_task_id="base-1",
            current_task_id="curr-1",
        )
        assert diff["baseline_task_id"] == "base-1"
        assert diff["current_task_id"] == "curr-1"
        assert diff["summary"] == {
            "baseline_total": 3,
            "current_total": 4,
            "new_count": 2,
            "fixed_count": 1,
            "persistent_count": 2,
            "suppressed_count": 0,
            "by_severity_new": {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0},
            "by_severity_fixed": {"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 0},
            "by_domain": {"security": 4, "quality": 0, "performance": 0},
        }
        assert [f["id"] for f in diff["persistent_findings"]] == ["c1", "c2"]
        assert [f["id"] for f in diff["new_findings"]] == ["c3", "c4"]
        assert [f["id"] for f in diff["fixed_findings"]] == ["b3"]


class TestSarifExport:
    def test_agent_sarif_structure_redaction_and_severity_mapping(self):
        secrets = _synthetic_secrets()
        task = AgentTask(id="agent-task-42", project_id="proj-1", created_by="u-1")
        code_context = json.dumps(
            {
                "start_line": 10,
                "end_line": 12,
                "highlight_start": 11,
                "highlight_end": 11,
                "lines": [
                    {"line": 10, "text": f"dsn = 'postgres://admin:{secrets['url_pass']}@db/app'"},
                    {"line": 11, "text": f"cursor.execute(f'SELECT {secrets['aws']}')"},
                    {"line": 12, "text": f"header = '{secrets['bearer']}'"},
                ],
            }
        )
        findings = [
            AgentFinding(
                id="f-crit",
                task_id="agent-task-42",
                vulnerability_type="sql_injection",
                severity="critical",
                title=f"SQLi {secrets['openai']}",
                description=f"Key leak {secrets['private_key']}",
                file_path="./src\\db.py",
                line_start=11,
                line_end=11,
                code_snippet=f"password = '{secrets['password_val']}'",
                code_context=code_context,
                fix_code=f"- password = '{secrets['password_val']}'\n+ password = os.environ['PW']",
                fix_description=f"Remove {secrets['aws']}",
                cwe_id="CWE-89",
                critic_verdict=CriticVerdict.ACCEPTED,
                counter_evidence=[f"saw {secrets['openai']} in request header"],
                verification_tier=VerificationTier.TIER_A_POC,
                finding_metadata={
                    "grounding_status": "grounded",
                    "reachability": "external_proven",
                },
            ),
            AgentFinding(
                id="f-med",
                task_id="agent-task-42",
                vulnerability_type="sql_injection",
                severity="medium",
                title="Second SQLi",
                file_path="src/db.py",
                line_start=30,
                code_snippet="cursor.execute(q2)",
                code_context="{not valid json",
                cwe_id="CWE-89",
                verification_tier=VerificationTier.TIER_C_STATIC,
            ),
            AgentFinding(
                id="f-low",
                task_id="agent-task-42",
                vulnerability_type="weak_crypto",
                severity="low",
                title="MD5 usage",
                file_path="src/hash.py",
                line_start=4,
            ),
            AgentFinding(
                id="f-info",
                task_id="agent-task-42",
                vulnerability_type="other",
                severity="info",
                title="Informational note",
                file_path="src/note.py",
                line_start=1,
            ),
        ]

        sarif = export_task_sarif(task, findings, kind="agent", tool_version="4.0.5")
        assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
        assert sarif["version"] == "2.1.0"

        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        assert driver["name"] == "ShadowLens"
        assert driver["version"] == "4.0.5"
        assert driver["informationUri"].startswith("https://")
        # Duplicate sql_injection rule must be deduplicated
        rule_ids = [r["id"] for r in driver["rules"]]
        assert rule_ids == [
            "shadowlens/sql-injection",
            "shadowlens/weak-crypto",
            "shadowlens/other",
        ]
        assert "external/cwe/cwe-89" in driver["rules"][0]["properties"]["tags"]
        assert driver["rules"][0]["properties"]["cwe"] == "CWE-89"
        assert driver["rules"][0]["properties"]["precision"]

        results = run["results"]
        assert [r["level"] for r in results] == ["error", "warning", "note", "note"]

        first = results[0]
        phys = first["locations"][0]["physicalLocation"]
        assert phys["artifactLocation"]["uri"] == "src/db.py"
        assert phys["region"]["startLine"] == 11
        assert phys["region"]["endLine"] == 11
        assert "snippet" in phys["region"]
        assert phys["contextRegion"]["startLine"] == 10
        assert phys["contextRegion"]["endLine"] == 12
        assert "snippet" in phys["contextRegion"]
        assert first["partialFingerprints"]["primaryLocationLineHash"]
        assert first["fixes"][0]["artifactChanges"][0]["replacements"][0]["deletedRegion"] == {
            "startLine": 11,
            "endLine": 11,
        }
        assert first["properties"]["severity"] == "critical"
        assert first["properties"]["grounding_status"] == "grounded"
        assert first["properties"]["critic_verdict"] == "accepted"
        assert first["properties"]["reachability"] == "external_proven"
        assert first["properties"]["verification_tier"] == "tier_a_poc"
        # Invalid JSON code_context is skipped cleanly
        assert "contextRegion" not in results[1]["locations"][0]["physicalLocation"]

        serialized = json.dumps(sarif)
        for label, value in secrets.items():
            assert value not in serialized, f"Leaked synthetic secret {label}"
        assert "synthetic.jwt.tokenvalue12345" not in serialized
        assert "MIIEowIBAAKCAQEASyntheticKeyBody" not in serialized

    def test_audit_sarif_export(self):
        task = AuditTask(id="audit-9", project_id="p-1", created_by="u-1", task_type="repository")
        issues = [
            AuditIssue(
                id="i-1",
                task_id="audit-9",
                file_path="./web/app.py",
                line_number=8,
                line_end=9,
                column_number=5,
                issue_type="xss",
                severity="high",
                title="Reflected XSS",
                description="Unsanitized query param",
                code_snippet="return f'<p>{q}</p>'",
                grounding_status="grounded",
                counter_evidence=["no html escaping"],
            )
        ]
        sarif = export_task_sarif(task, issues, kind="audit")
        res = sarif["runs"][0]["results"][0]
        assert res["ruleId"] == "shadowlens/xss"
        assert res["level"] == "error"
        assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "web/app.py"
        assert res["locations"][0]["physicalLocation"]["region"]["startColumn"] == 5
        assert res["properties"]["counter_evidence"] == ["no html escaping"]


class TestCiGateCli:
    def _run_gate(self, *args: str, env_extra: dict[str, str] | None = None):
        env = os.environ.copy()
        env.pop("SHADOWLENS_TOKEN", None)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [sys.executable, str(CI_GATE_SCRIPT), *args],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_offline_sarif_pass_fail_and_errors(self, tmp_path: Path):
        sarif_doc = export_task_sarif(
            SimpleNamespace(id="t1"),
            [
                {
                    "id": "1",
                    "vulnerability_type": "xss",
                    "severity": "high",
                    "title": "XSS",
                    "file_path": "a.py",
                    "line_start": 3,
                },
                {
                    "id": "2",
                    "vulnerability_type": "weak_crypto",
                    "severity": "low",
                    "title": "MD5",
                    "file_path": "b.py",
                    "line_start": 7,
                },
            ],
            kind="agent",
        )
        sarif_file = tmp_path / "out.sarif"
        sarif_file.write_text(json.dumps(sarif_doc), encoding="utf-8")
        summary_file = tmp_path / "summary.md"

        # Fail on high (1 > 0)
        fail_res = self._run_gate(
            "--sarif",
            str(sarif_file),
            "--fail-on",
            "critical,high",
            "--max-count",
            "0",
            "--summary-md",
            str(summary_file),
        )
        assert fail_res.returncode == 2
        md = summary_file.read_text(encoding="utf-8")
        assert "FAIL" in md
        assert "a.py:3" in md

        # Pass when max-count allows 1
        pass_res = self._run_gate(
            "--sarif",
            str(sarif_file),
            "--fail-on",
            "critical,high",
            "--max-count",
            "1",
        )
        assert pass_res.returncode == 0

        # Invalid JSON -> exit 1
        bad_file = tmp_path / "bad.sarif"
        bad_file.write_text("{not-json", encoding="utf-8")
        assert self._run_gate("--sarif", str(bad_file)).returncode == 1

        # Invalid schema -> exit 1
        bad_schema = tmp_path / "bad_schema.sarif"
        bad_schema.write_text(json.dumps({"version": "1.0.0", "runs": []}), encoding="utf-8")
        assert self._run_gate("--sarif", str(bad_schema)).returncode == 1

        # Bad CLI flag must exit 1 (not collide with gate code 2)
        assert self._run_gate("--unknown-flag").returncode == 1

    def test_online_api_export_and_new_only_diff(self):
        seen_requests: list[tuple[str, dict[str, str], str]] = []
        sarif_payload = export_task_sarif(
            SimpleNamespace(id="audit-1"),
            [
                {
                    "id": "i1",
                    "issue_type": "sqli",
                    "severity": "critical",
                    "title": "SQLi",
                    "file_path": "db.py",
                    "line_number": 9,
                }
            ],
            kind="audit",
        )
        diff_pass_payload = compute_task_diff(
            [
                {
                    "id": "b1",
                    "vulnerability_type": "sqli",
                    "severity": "critical",
                    "file_path": "db.py",
                    "code_snippet": "execute(q)",
                }
            ],
            [
                {
                    "id": "c1",
                    "vulnerability_type": "sqli",
                    "severity": "critical",
                    "file_path": "db.py",
                    "code_snippet": "execute(q)",
                },
                {
                    "id": "c2",
                    "vulnerability_type": "info_leak",
                    "severity": "low",
                    "file_path": "ui.py",
                    "code_snippet": "print(ver)",
                },
            ],
            baseline_task_id="base-1",
            current_task_id="curr-1",
        )
        diff_fail_payload = compute_task_diff(
            [],
            [
                {
                    "id": "c9",
                    "vulnerability_type": "rce",
                    "severity": "high",
                    "file_path": "cmd.py",
                    "code_snippet": "os.system(x)",
                }
            ],
            baseline_task_id="base-2",
            current_task_id="curr-2",
        )

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                parsed = urlparse(self.path)
                auth = self.headers.get("Authorization", "")
                seen_requests.append((parsed.path, parse_qs(parsed.query), auth))
                if parsed.path == "/api/v1/tasks/audit-1/export/sarif":
                    body = sarif_payload
                elif parsed.path == "/api/v1/agent-tasks/curr-1/diff":
                    body = diff_pass_payload
                elif parsed.path == "/api/v1/agent-tasks/curr-2/diff":
                    body = diff_fail_payload
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                encoded = json.dumps(body).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, format, *args):  # noqa: A002
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        api_url = f"http://127.0.0.1:{port}"
        try:
            # Missing token -> exit 1
            no_tok = self._run_gate("--api-url", api_url, "--task-id", "audit-1")
            assert no_tok.returncode == 1

            # --new-only without --baseline-task-id -> exit 1
            no_base = self._run_gate(
                "--api-url",
                api_url,
                "--task-id",
                "curr-1",
                "--new-only",
                env_extra={"SHADOWLENS_TOKEN": "tok-123"},
            )
            assert no_base.returncode == 1

            # Audit export endpoint -> critical finding fails with exit 2
            res_export = self._run_gate(
                "--api-url",
                api_url,
                "--task-id",
                "audit-1",
                "--task-type",
                "audit",
                env_extra={"SHADOWLENS_TOKEN": "tok-123"},
            )
            assert res_export.returncode == 2

            # Agent --new-only ignores persistent critical -> passes with exit 0
            res_diff_pass = self._run_gate(
                "--api-url",
                api_url,
                "--task-id",
                "curr-1",
                "--task-type",
                "agent",
                "--baseline-task-id",
                "base-1",
                "--new-only",
                env_extra={"SHADOWLENS_TOKEN": "tok-123"},
            )
            assert res_diff_pass.returncode == 0

            # Agent --new-only fails when a new high finding is introduced -> exit 2
            res_diff_fail = self._run_gate(
                "--api-url",
                api_url,
                "--task-id",
                "curr-2",
                "--task-type",
                "agent",
                "--baseline-task-id",
                "base-2",
                "--new-only",
                env_extra={"SHADOWLENS_TOKEN": "tok-123"},
            )
            assert res_diff_fail.returncode == 2
        finally:
            server.shutdown()
            server.server_close()

        assert seen_requests == [
            ("/api/v1/tasks/audit-1/export/sarif", {}, "Bearer tok-123"),
            (
                "/api/v1/agent-tasks/curr-1/diff",
                {"baseline_task_id": ["base-1"]},
                "Bearer tok-123",
            ),
            (
                "/api/v1/agent-tasks/curr-2/diff",
                {"baseline_task_id": ["base-2"]},
                "Bearer tok-123",
            ),
        ]


async def _build_endpoint_test_env():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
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

    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    owner = User(id="u-owner", email="owner@example.com", hashed_password="x", is_active=True)
    other = User(id="u-other", email="other@example.com", hashed_password="x", is_active=True)
    proj_a = Project(id="proj-a", name="Project A", owner_id=owner.id)
    proj_b = Project(id="proj-b", name="Project B", owner_id=other.id)
    async with session_factory() as db:
        db.add_all([owner, other, proj_a, proj_b])
        await db.commit()

    app = FastAPI()
    app.include_router(tasks_endpoint.router, prefix="/api/v1/tasks")
    app.include_router(agent_tasks_endpoint.router, prefix="/api/v1/agent-tasks")

    async def override_db():
        async with session_factory() as db:
            yield db

    app.dependency_overrides[get_db] = override_db
    return engine, session_factory, app, owner, other, proj_a, proj_b


class TestDiffAndSarifEndpoints:
    @pytest.mark.asyncio
    async def test_audit_diff_and_sarif_endpoints_authz_baseline_and_redaction(self):
        secrets = _synthetic_secrets()
        (
            engine,
            session_factory,
            app,
            owner,
            other,
            proj_a,
            proj_b,
        ) = await _build_endpoint_test_env()
        t0 = datetime(2026, 1, 1, 10, 0, tzinfo=UTC)
        try:
            async with session_factory() as db:
                base_task = AuditTask(
                    id="audit-base",
                    project_id=proj_a.id,
                    created_by=owner.id,
                    task_type="repository",
                    status="completed",
                    created_at=t0,
                )
                running_mid = AuditTask(
                    id="audit-running",
                    project_id=proj_a.id,
                    created_by=owner.id,
                    task_type="repository",
                    status="running",
                    created_at=t0 + timedelta(minutes=5),
                )
                curr_task = AuditTask(
                    id="audit-curr",
                    project_id=proj_a.id,
                    created_by=owner.id,
                    task_type="repository",
                    status="completed",
                    created_at=t0 + timedelta(minutes=10),
                )
                later_task = AuditTask(
                    id="audit-later",
                    project_id=proj_a.id,
                    created_by=owner.id,
                    task_type="repository",
                    status="completed",
                    created_at=t0 + timedelta(minutes=20),
                )
                other_proj_task = AuditTask(
                    id="audit-other",
                    project_id=proj_b.id,
                    created_by=other.id,
                    task_type="repository",
                    status="completed",
                    created_at=t0 + timedelta(minutes=3),
                )
                db.add_all([base_task, running_mid, curr_task, later_task, other_proj_task])
                db.add_all(
                    [
                        AuditIssue(
                            id="i-base-persist",
                            task_id=base_task.id,
                            file_path="app/db.py",
                            line_number=10,
                            issue_type="sql_injection",
                            severity="high",
                            title="SQLi",
                            code_snippet="cursor.execute(sql)",
                        ),
                        AuditIssue(
                            id="i-base-fixed",
                            task_id=base_task.id,
                            file_path="app/old.py",
                            line_number=4,
                            issue_type="xss",
                            severity="medium",
                            title="Old XSS",
                            code_snippet="render_raw(x)",
                        ),
                        AuditIssue(
                            id="i-running-ignore",
                            task_id=running_mid.id,
                            file_path="app/ignore.py",
                            line_number=1,
                            issue_type="other",
                            severity="low",
                            title="Ignore me",
                            code_snippet="noop()",
                        ),
                        AuditIssue(
                            id="i-curr-persist",
                            task_id=curr_task.id,
                            file_path="./app/db.py",
                            line_number=55,
                            issue_type="sql_injection",
                            severity="high",
                            title="SQLi",
                            code_snippet="55 | cursor.execute(sql)  # shifted",
                        ),
                        AuditIssue(
                            id="i-curr-new",
                            task_id=curr_task.id,
                            file_path="app/secret.py",
                            line_number=7,
                            issue_type="hardcoded_secret",
                            severity="critical",
                            title=f"Leaked {secrets['aws']}",
                            description=f"Token {secrets['openai']}",
                            code_snippet=f"password = '{secrets['password_val']}'",
                        ),
                    ]
                )
                await db.commit()

            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                # Unauthenticated -> 401
                assert (await client.get("/api/v1/tasks/audit-curr/diff")).status_code == 401
                assert (
                    await client.get("/api/v1/tasks/audit-curr/export/sarif")
                ).status_code == 401

                # Other user -> 403
                app.dependency_overrides[deps.get_current_user] = lambda: other
                assert (await client.get("/api/v1/tasks/audit-curr/diff")).status_code == 403
                assert (
                    await client.get("/api/v1/tasks/audit-curr/export/sarif")
                ).status_code == 403

                # Owner checks
                app.dependency_overrides[deps.get_current_user] = lambda: owner
                assert (await client.get("/api/v1/tasks/missing/diff")).status_code == 404
                assert (
                    await client.get(
                        "/api/v1/tasks/audit-curr/diff",
                        params={"baseline_task_id": "audit-other"},
                    )
                ).status_code in {400, 404}

                # Auto-baseline selects audit-base (skips running & other project & later task)
                diff_resp = await client.get("/api/v1/tasks/audit-curr/diff")
                assert diff_resp.status_code == 200, diff_resp.text
                diff = diff_resp.json()
                assert diff["baseline_task_id"] == "audit-base"
                assert diff["current_task_id"] == "audit-curr"
                assert diff["summary"]["baseline_total"] == 2
                assert diff["summary"]["current_total"] == 2
                assert diff["summary"]["persistent_count"] == 1
                assert diff["summary"]["new_count"] == 1
                assert diff["summary"]["fixed_count"] == 1
                assert [f["id"] for f in diff["persistent_findings"]] == ["i-curr-persist"]
                assert [f["id"] for f in diff["new_findings"]] == ["i-curr-new"]
                assert [f["id"] for f in diff["fixed_findings"]] == ["i-base-fixed"]
                diff_raw = json.dumps(diff)
                assert secrets["aws"] not in diff_raw
                assert secrets["password_val"] not in diff_raw

                # No earlier completed task for audit-base -> empty baseline
                first_diff = await client.get("/api/v1/tasks/audit-base/diff")
                assert first_diff.status_code == 200
                assert first_diff.json()["baseline_task_id"] is None
                assert first_diff.json()["summary"]["baseline_total"] == 0
                assert first_diff.json()["summary"]["new_count"] == 2

                # SARIF export
                sarif_resp = await client.get("/api/v1/tasks/audit-curr/export/sarif")
                assert sarif_resp.status_code == 200, sarif_resp.text
                assert sarif_resp.headers["content-type"].startswith("application/sarif+json")
                assert (
                    sarif_resp.headers["content-disposition"]
                    == 'attachment; filename="shadowlens-audit-audit-curr.sarif"'
                )
                sarif_doc = sarif_resp.json()
                assert sarif_doc["version"] == "2.1.0"
                assert sarif_doc["runs"][0]["tool"]["driver"]["name"] == "ShadowLens"
                assert len(sarif_doc["runs"][0]["results"]) == 2
                sarif_raw = sarif_resp.text
                for label, secret_val in secrets.items():
                    assert secret_val not in sarif_raw, f"Leaked {label} in audit SARIF"
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_agent_diff_and_sarif_endpoints_authz_filtering_and_redaction(self):
        secrets = _synthetic_secrets()
        (
            engine,
            session_factory,
            app,
            owner,
            other,
            proj_a,
            proj_b,
        ) = await _build_endpoint_test_env()
        t0 = datetime(2026, 2, 1, 8, 0, tzinfo=UTC)
        try:
            async with session_factory() as db:
                base_task = AgentTask(
                    id="agent-base",
                    project_id=proj_a.id,
                    created_by=owner.id,
                    status=AgentTaskStatus.COMPLETED,
                    created_at=t0,
                )
                failed_mid = AgentTask(
                    id="agent-failed",
                    project_id=proj_a.id,
                    created_by=owner.id,
                    status=AgentTaskStatus.FAILED,
                    created_at=t0 + timedelta(minutes=5),
                )
                curr_task = AgentTask(
                    id="agent-curr",
                    project_id=proj_a.id,
                    created_by=owner.id,
                    status=AgentTaskStatus.COMPLETED,
                    created_at=t0 + timedelta(minutes=10),
                )
                other_proj_task = AgentTask(
                    id="agent-other",
                    project_id=proj_b.id,
                    created_by=other.id,
                    status=AgentTaskStatus.COMPLETED,
                    created_at=t0 + timedelta(minutes=4),
                )
                db.add_all([base_task, failed_mid, curr_task, other_proj_task])
                db.add_all(
                    [
                        AgentFinding(
                            id="f-base-persist",
                            task_id=base_task.id,
                            vulnerability_type="ssrf",
                            severity="high",
                            title="SSRF",
                            file_path="app/net.py",
                            line_start=12,
                            code_snippet="requests.get(url)",
                            status=FindingStatus.CONFIRMED,
                        ),
                        AgentFinding(
                            id="f-base-rejected",
                            task_id=base_task.id,
                            vulnerability_type="xss",
                            severity="medium",
                            title="Rejected baseline FP",
                            file_path="app/ui.py",
                            line_start=3,
                            code_snippet="escape(x)",
                            critic_verdict=CriticVerdict.REJECTED_FP,
                        ),
                        AgentFinding(
                            id="f-curr-persist",
                            task_id=curr_task.id,
                            vulnerability_type="ssrf",
                            severity="high",
                            title="SSRF",
                            file_path="/workspace/app/net.py",
                            line_start=48,
                            code_snippet="requests.get(url)  # moved",
                            status=FindingStatus.NEW,
                        ),
                        AgentFinding(
                            id="f-curr-new",
                            task_id=curr_task.id,
                            vulnerability_type="command_injection",
                            severity="critical",
                            title=f"RCE {secrets['openai']}",
                            description=f"Key {secrets['private_key']}",
                            file_path="app/exec.py",
                            line_start=20,
                            code_snippet=f"Authorization: {secrets['bearer']}",
                            status=FindingStatus.VERIFIED,
                        ),
                        AgentFinding(
                            id="f-curr-critic-fp",
                            task_id=curr_task.id,
                            vulnerability_type="weak_crypto",
                            severity="low",
                            title="Critic FP",
                            file_path="app/hash.py",
                            line_start=5,
                            critic_verdict=CriticVerdict.REJECTED_FP,
                        ),
                        AgentFinding(
                            id="f-curr-status-fp",
                            task_id=curr_task.id,
                            vulnerability_type="other",
                            severity="low",
                            title="Manual FP",
                            file_path="app/misc.py",
                            line_start=9,
                            status=FindingStatus.FALSE_POSITIVE,
                        ),
                        AgentFinding(
                            id="f-curr-status-rejected",
                            task_id=curr_task.id,
                            vulnerability_type="other",
                            severity="low",
                            title="Manual rejected_fp",
                            file_path="app/misc2.py",
                            line_start=11,
                            status="rejected_fp",
                        ),
                    ]
                )
                await db.commit()

            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                # Unauthenticated -> 401
                assert (await client.get("/api/v1/agent-tasks/agent-curr/diff")).status_code == 401
                assert (
                    await client.get("/api/v1/agent-tasks/agent-curr/export/sarif")
                ).status_code == 401

                # Unauthorized other user -> 403
                app.dependency_overrides[deps.get_current_user] = lambda: other
                assert (await client.get("/api/v1/agent-tasks/agent-curr/diff")).status_code == 403
                assert (
                    await client.get("/api/v1/agent-tasks/agent-curr/export/sarif")
                ).status_code == 403

                # Owner checks
                app.dependency_overrides[deps.get_current_user] = lambda: owner
                assert (
                    await client.get(
                        "/api/v1/agent-tasks/agent-curr/diff",
                        params={"baseline_task_id": "agent-other"},
                    )
                ).status_code in {400, 404}

                # Auto-baseline skips failed and cross-project tasks, excludes rejected/FP findings
                diff_resp = await client.get("/api/v1/agent-tasks/agent-curr/diff")
                assert diff_resp.status_code == 200, diff_resp.text
                diff = diff_resp.json()
                assert diff["baseline_task_id"] == "agent-base"
                assert diff["summary"]["baseline_total"] == 1
                assert diff["summary"]["current_total"] == 2
                assert diff["summary"]["persistent_count"] == 1
                assert diff["summary"]["new_count"] == 1
                assert diff["summary"]["fixed_count"] == 0
                assert [f["id"] for f in diff["persistent_findings"]] == ["f-curr-persist"]
                assert [f["id"] for f in diff["new_findings"]] == ["f-curr-new"]

                # SARIF excludes rejected/FP findings, has proper media type/filename, redacts secrets
                sarif_resp = await client.get("/api/v1/agent-tasks/agent-curr/export/sarif")
                assert sarif_resp.status_code == 200, sarif_resp.text
                assert sarif_resp.headers["content-type"].startswith("application/sarif+json")
                assert (
                    sarif_resp.headers["content-disposition"]
                    == 'attachment; filename="shadowlens-agent-agent-curr.sarif"'
                )
                sarif_doc = sarif_resp.json()
                assert sarif_doc["version"] == "2.1.0"
                results = sarif_doc["runs"][0]["results"]
                assert len(results) == 2
                assert {r["ruleId"] for r in results} == {
                    "shadowlens/command-injection",
                    "shadowlens/ssrf",
                }
                sarif_raw = sarif_resp.text
                for label, secret_val in secrets.items():
                    assert secret_val not in sarif_raw, f"Leaked {label} in agent SARIF"
                assert "synthetic.jwt.tokenvalue12345" not in sarif_raw
                assert "MIIEowIBAAKCAQEASyntheticKeyBody" not in sarif_raw
        finally:
            await engine.dispose()
