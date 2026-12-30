"""Tests for ShadowLens v24 governance (suppressions, health trend) and reachable SCA."""

from __future__ import annotations

import json
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.endpoints import governance as governance_ep
from app.core.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    CriticVerdict,
    FindingStatus,
)
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.services.audit_engine.vuln_db.store import OfflineVulnDbStore
from app.services.finding_diff import (
    compute_finding_fingerprint,
    compute_project_health_trend,
    compute_task_diff,
    normalize_agent_finding,
    normalize_audit_issue,
)
from app.services.reachable_sca import CURATED_CVE_RULES, analyze_reachable_sca
from app.services.sbom_service import generate_cyclonedx_sbom
from app.services.suppression_store import (
    delete_suppression,
    get_active_suppression_map,
    is_suppression_active,
    list_suppressions,
    upsert_suppression,
)
from app.services.zip_storage import save_project_zip


class TestSuppressionStore:
    def test_crud_redaction_expiration_and_traversal_safety(self, tmp_path: Path, monkeypatch):
        monkeypatch.setenv("SHADOWLENS_SUPPRESSION_DIR", str(tmp_path / "suppressions"))
        secret_tok = "sk-" + "SyntheticSecretToken999988887777"
        now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)

        created = upsert_suppression(
            "../escape/proj",
            fingerprint="fp-1",
            status="accepted_risk",
            reason=f"Accepted due to gateway filter token={secret_tok} " + ("x" * 1200),
            expires_at=(now + timedelta(days=7)).isoformat(),
            created_by="user-1",
            finding_title=f"Leak {secret_tok}",
            file_path="app/api.py",
            rule_type="ssrf",
            issue_domain="security",
        )
        assert created["fingerprint"] == "fp-1"
        assert created["status"] == "accepted_risk"
        assert secret_tok not in created["reason"]
        assert secret_tok not in created["finding_title"]
        assert len(created["reason"]) <= 1000
        assert is_suppression_active(created, now=now) is True
        assert is_suppression_active(created, now=now + timedelta(days=7)) is False

        # Traversal attempt stays strictly inside SHADOWLENS_SUPPRESSION_DIR.
        files = list((tmp_path / "suppressions").glob("*.json"))
        assert len(files) == 1
        assert files[0].resolve().is_relative_to((tmp_path / "suppressions").resolve())

        # Upsert updates existing rule by fingerprint without duplicating ID.
        updated = upsert_suppression(
            "../escape/proj",
            fingerprint="fp-1",
            status="wont_fix",
            reason="Updated rationale",
            expires_at=(now - timedelta(minutes=1)).isoformat(),
            issue_domain="quality",
        )
        assert updated["id"] == created["id"]
        assert updated["status"] == "wont_fix"
        assert updated["issue_domain"] == "quality"
        assert len(list_suppressions("../escape/proj")) == 1
        assert list_suppressions("../escape/proj", active_only=True, now=now) == []
        assert get_active_suppression_map("../escape/proj", now=now) == {}

        # Invalid status rejected.
        with pytest.raises(ValueError, match="Invalid suppression status"):
            upsert_suppression("../escape/proj", fingerprint="fp-2", status="bogus")

        # Delete removes entry.
        assert delete_suppression("../escape/proj", created["id"]) is True
        assert delete_suppression("../escape/proj", created["id"]) is False
        assert list_suppressions("../escape/proj") == []

    def test_concurrent_upserts_are_atomic(self, tmp_path: Path, monkeypatch):
        monkeypatch.setenv("SHADOWLENS_SUPPRESSION_DIR", str(tmp_path / "suppressions"))

        def _write(i: int) -> None:
            upsert_suppression(
                "proj-concurrent",
                fingerprint=f"fp-{i}",
                status="false_positive",
                reason=f"rule {i}",
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(_write, range(24)))

        rules = list_suppressions("proj-concurrent")
        assert len(rules) == 24
        assert {r["fingerprint"] for r in rules} == {f"fp-{i}" for i in range(24)}
        assert list((tmp_path / "suppressions").glob("*.tmp")) == []


class TestFindingDiffGovernance:
    def test_issue_domain_suppression_exclusion_and_health_trend(self):
        sqli = normalize_agent_finding(
            {
                "id": "f-sec",
                "vulnerability_type": "sql_injection",
                "severity": "high",
                "file_path": "app/db.py",
                "code_snippet": "cursor.execute(sql)",
            }
        )
        quality = normalize_agent_finding(
            {
                "id": "f-qual",
                "vulnerability_type": "cyclomatic_complexity",
                "severity": "medium",
                "file_path": "app/service.py",
                "code_snippet": "def big_fn(): pass",
                "finding_metadata": {"issue_domain": "quality"},
            }
        )
        perf = normalize_audit_issue(
            {
                "id": "i-perf",
                "issue_type": "n_plus_one",
                "severity": "low",
                "file_path": "app/repo.py",
                "code_snippet": "for x in xs: db.query(x)",
            }
        )
        assert sqli["issue_domain"] == "security"
        assert quality["issue_domain"] == "quality"
        assert perf["issue_domain"] == "performance"

        # Suppressed baseline finding moves to suppressed and is NOT flagged as fixed/persistent.
        diff = compute_task_diff(
            [sqli, quality],
            [sqli, quality, perf],
            baseline_task_id="t1",
            current_task_id="t2",
            suppressed_fingerprints={sqli["fingerprint"]},
        )
        assert [f["id"] for f in diff["suppressed"]] == ["f-sec"]
        assert [f["id"] for f in diff["persistent_findings"]] == ["f-qual"]
        assert [f["id"] for f in diff["new_findings"]] == ["i-perf"]
        assert diff["fixed_findings"] == []
        assert diff["summary"]["suppressed_count"] == 1
        assert diff["summary"]["persistent_count"] == 1
        assert diff["summary"]["new_count"] == 1
        assert diff["summary"]["by_domain"] == {"security": 0, "quality": 1, "performance": 1}

        t1 = datetime(2026, 3, 1, 10, 0, tzinfo=UTC)
        t2 = datetime(2026, 3, 2, 10, 0, tzinfo=UTC)
        trend = compute_project_health_trend(
            [
                {
                    "task_id": "task-2",
                    "created_at": t2,
                    "audit_plan": {"audit_domain": "all"},
                    "status": "completed",
                    "findings": [sqli, quality, perf],
                },
                {
                    "task_id": "task-1",
                    "created_at": t1,
                    "audit_domain": "security",
                    "status": "completed",
                    "findings": [sqli],
                },
            ],
            suppressed_fingerprints={sqli["fingerprint"]},
        )
        assert [p["task_id"] for p in trend] == ["task-1", "task-2"]
        assert trend[0]["active_count"] == 0
        assert trend[0]["suppressed_count"] == 1
        assert trend[1]["audit_domain"] == "all"
        assert trend[1]["active_count"] == 2
        assert trend[1]["suppressed_count"] == 1
        assert trend[1]["by_domain"] == {"security": 0, "quality": 1, "performance": 1}
        assert trend[1]["by_severity"] == {
            "critical": 0,
            "high": 0,
            "medium": 1,
            "low": 1,
            "info": 0,
        }


class TestReachableScaAndSbom:
    def test_curated_rule_table_coverage(self):
        assert len(CURATED_CVE_RULES) >= 30
        ecosystems = {r.ecosystem for r in CURATED_CVE_RULES}
        assert ecosystems == {"PyPI", "npm", "Maven", "Go"}

    def test_python_js_java_go_reachability_and_noise_reduction(self, tmp_path: Path):
        proj = tmp_path / "polyglot_src"
        proj.mkdir()
        (proj / "requirements.txt").write_text(
            "PyYAML==5.3\nrequests==2.31.0\nJinja2==3.1.2\nparamiko==3.3.0\n",
            encoding="utf-8",
        )
        (proj / "app.py").write_text(
            "import yaml\n"
            "import requests\n"
            "from jinja2 import Template\n"
            "def load_cfg(raw):\n"
            "    return yaml.load(raw)\n"
            "def dict_lookup(cfg):\n"
            "    # Unrelated .get() must NOT make unused requests reachable.\n"
            "    return cfg.get('key')\n",
            encoding="utf-8",
        )
        # Test directory import must be ignored for production reachability.
        tests_dir = proj / "tests"
        tests_dir.mkdir()
        (tests_dir / "test_ssh.py").write_text(
            "import paramiko\nclient = paramiko.SSHClient()\nclient.connect('h')\n",
            encoding="utf-8",
        )
        # Oversized file (>1MB) must be skipped.
        (proj / "huge.py").write_text("import paramiko\nparamiko.SSHClient()\n" + ("#a" * 600_000))

        (proj / "package-lock.json").write_text(
            json.dumps(
                {
                    "name": "web",
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"name": "web"},
                        "node_modules/lodash": {"version": "4.17.20"},
                        "node_modules/ejs": {"version": "3.1.6"},
                        "node_modules/minimist": {"version": "1.2.5"},
                    },
                }
            ),
            encoding="utf-8",
        )
        (proj / "web.js").write_text(
            "const _ = require('lodash');\n"
            "const ejs = require('ejs');\n"
            "_.template('<%= x %>');\n"
            "function noop(map) { return map.render('nope'); }\n",
            encoding="utf-8",
        )

        (proj / "pom.xml").write_text(
            "<project><dependencies>"
            "<dependency><groupId>org.apache.logging.log4j</groupId>"
            "<artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>"
            "<dependency><groupId>com.alibaba</groupId>"
            "<artifactId>fastjson</artifactId><version>1.2.80</version></dependency>"
            "</dependencies></project>",
            encoding="utf-8",
        )
        (proj / "App.java").write_text(
            "import org.apache.logging.log4j.LogManager;\n"
            "class App { void f() { LogManager.getLogger(App.class).info(\"hi\"); } }\n",
            encoding="utf-8",
        )

        (proj / "go.mod").write_text(
            "module example.com/app\n\nrequire (\n"
            "\tgopkg.in/yaml.v3 v3.0.0\n"
            "\tgithub.com/dgrijalva/jwt-go v3.2.0\n"
            ")\n",
            encoding="utf-8",
        )
        (proj / "main.go").write_text(
            'package main\nimport "gopkg.in/yaml.v3"\nfunc f(b []byte) { yaml.Unmarshal(b, nil) }\n',
            encoding="utf-8",
        )

        result = analyze_reachable_sca(proj, online_osv=False)
        by_cve = {f["cve_id"]: f for f in result["findings"]}

        assert by_cve["CVE-2020-14343"]["reachability"] == "reachable_confirmed"
        assert by_cve["CVE-2020-14343"]["call_sites"][0]["symbol"] == "load"
        assert by_cve["CVE-2024-35195"]["reachability"] == "imported_only"
        assert by_cve["CVE-2024-34064"]["reachability"] == "imported_only"
        assert by_cve["CVE-2023-48795"]["reachability"] == "unreachable_dependency"

        assert by_cve["CVE-2021-23337"]["reachability"] == "reachable_confirmed"
        assert by_cve["CVE-2022-29078"]["reachability"] == "imported_only"
        assert by_cve["CVE-2021-44906"]["reachability"] == "unreachable_dependency"

        assert by_cve["CVE-2021-44228"]["reachability"] == "reachable_confirmed"
        assert by_cve["CVE-2022-25845"]["reachability"] == "unreachable_dependency"

        assert by_cve["CVE-2022-28948"]["reachability"] == "reachable_confirmed"
        assert by_cve["CVE-2020-26160"]["reachability"] == "unreachable_dependency"

        # Reachable findings come first.
        ranks = [
            {"reachable_confirmed": 0, "imported_only": 1, "unreachable_dependency": 2}[
                f["reachability"]
            ]
            for f in result["findings"]
        ]
        assert ranks == sorted(ranks)
        summary = result["summary"]
        assert summary["reachable_confirmed"] >= 4
        assert summary["unreachable_dependency"] >= 4
        assert summary["noise_reduction_pct"] > 0

        # Verify SBOM VEX integration embeds reachability states & properties.
        bom = generate_cyclonedx_sbom(proj, "Polyglot App", include_reachability=True)
        vulns = {v["id"]: v for v in bom["vulnerabilities"]}
        assert vulns["CVE-2020-14343"]["analysis"]["state"] == "exploitable"
        assert vulns["CVE-2024-35195"]["analysis"]["state"] == "in_triage"
        assert vulns["CVE-2023-48795"]["analysis"]["state"] == "not_affected"
        assert vulns["CVE-2023-48795"]["analysis"]["justification"] == "code_not_reachable"
        yaml_props = {p["name"]: p["value"] for p in vulns["CVE-2020-14343"]["properties"]}
        assert yaml_props["shadowlens:reachability"] == "reachable_confirmed"
        assert int(yaml_props["shadowlens:call_sites_count"]) >= 1

        # include_reachability=False retains default in_triage without reachability properties.
        bom_plain = generate_cyclonedx_sbom(proj, "Polyglot App", include_reachability=False)
        plain_vulns = {v["id"]: v for v in bom_plain["vulnerabilities"]}
        assert plain_vulns["CVE-2023-48795"]["analysis"]["state"] == "in_triage"
        assert all(
            p["name"] != "shadowlens:reachability"
            for p in (plain_vulns["CVE-2023-48795"].get("properties") or ())
        )

    def test_online_osv_querybatch_and_non_fatal_fallback(self, tmp_path: Path):
        proj = tmp_path / "osv_demo"
        proj.mkdir()
        (proj / "requirements.txt").write_text("demo-pkg==1.0.0\n", encoding="utf-8")
        (proj / "app.py").write_text("import demo_pkg\n", encoding="utf-8")

        empty_db = tmp_path / "empty_db"
        empty_db.mkdir()
        (empty_db / "cve_seed.json").write_text('{"advisories": []}', encoding="utf-8")
        store = OfflineVulnDbStore(builtin_dir=empty_db, data_dir=tmp_path / "user_db")

        seen_requests: list[httpx.Request] = []

        def _ok_handler(request: httpx.Request) -> httpx.Response:
            seen_requests.append(request)
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "vulns": [
                                {"id": "OSV-2026-0001", "summary": "Mock online advisory"},
                            ]
                        }
                    ]
                },
            )

        # Default offline mode must NOT call network.
        offline = analyze_reachable_sca(
            proj, online_osv=False, store=store, transport=httpx.MockTransport(_ok_handler)
        )
        assert offline["findings"] == []
        assert seen_requests == []

        # Online mode hits OSV querybatch and classifies import reachability.
        online = analyze_reachable_sca(
            proj, online_osv=True, store=store, transport=httpx.MockTransport(_ok_handler)
        )
        assert len(seen_requests) == 1
        assert str(seen_requests[0].url) == "https://api.osv.dev/v1/querybatch"
        assert len(online["findings"]) == 1
        assert online["findings"][0]["cve_id"] == "OSV-2026-0001"
        assert online["findings"][0]["source"] == "osv_online"
        assert online["findings"][0]["reachability"] == "imported_only"

        # Network error falls back cleanly without crashing.
        def _fail_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectTimeout("timeout")

        fallback = analyze_reachable_sca(
            proj, online_osv=True, store=store, transport=httpx.MockTransport(_fail_handler)
        )
        assert fallback["findings"] == []


class TestGovernanceEndpoints:
    async def test_suppression_health_trend_and_reachable_sca_endpoints(
        self, tmp_path: Path, monkeypatch
    ):
        monkeypatch.setenv("SHADOWLENS_SUPPRESSION_DIR", str(tmp_path / "suppressions"))
        monkeypatch.setattr(settings, "ZIP_STORAGE_PATH", str(tmp_path / "zips"))

        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as conn:
            await conn.run_sync(
                Base.metadata.create_all,
                tables=[
                    User.__table__,
                    Project.__table__,
                    ProjectMember.__table__,
                    AgentTask.__table__,
                    AgentFinding.__table__,
                ],
            )
        factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        owner = User(id="u-owner", email="owner@example.com", hashed_password="x", role="member")
        viewer = User(id="u-viewer", email="viewer@example.com", hashed_password="x", role="member")
        stranger = User(
            id="u-stranger", email="stranger@example.com", hashed_password="x", role="member"
        )
        proj = Project(id="proj-gov", name="Gov Demo", source_type="zip", owner_id=owner.id)
        other_proj = Project(
            id="proj-other", name="Other Demo", source_type="zip", owner_id=stranger.id
        )

        t1 = datetime(2026, 4, 1, 8, 0, tzinfo=UTC)
        t2 = datetime(2026, 4, 2, 8, 0, tzinfo=UTC)

        async with factory() as db:
            db.add_all([owner, viewer, stranger, proj, other_proj])
            db.add(ProjectMember(project_id=proj.id, user_id=viewer.id, role="viewer"))
            task1 = AgentTask(
                id="task-1",
                project_id=proj.id,
                created_by=owner.id,
                status=AgentTaskStatus.COMPLETED,
                audit_plan={"audit_domain": "security"},
                created_at=t1,
            )
            task2 = AgentTask(
                id="task-2",
                project_id=proj.id,
                created_by=owner.id,
                status=AgentTaskStatus.COMPLETED,
                audit_plan={"audit_domain": "all"},
                created_at=t2,
            )
            other_task = AgentTask(
                id="task-other",
                project_id=other_proj.id,
                created_by=stranger.id,
                status=AgentTaskStatus.COMPLETED,
                created_at=t1,
            )
            f1 = AgentFinding(
                id="find-1",
                task_id=task1.id,
                vulnerability_type="sql_injection",
                severity="high",
                title="SQLi",
                file_path="app/db.py",
                line_start=10,
                code_snippet="cursor.execute(sql)",
                status=FindingStatus.CONFIRMED,
            )
            f2 = AgentFinding(
                id="find-2",
                task_id=task2.id,
                vulnerability_type="sql_injection",
                severity="high",
                title="SQLi",
                file_path="app/db.py",
                line_start=25,
                code_snippet="cursor.execute(sql)  # shifted",
                status=FindingStatus.NEW,
            )
            f3 = AgentFinding(
                id="find-3",
                task_id=task2.id,
                vulnerability_type="n_plus_one",
                severity="medium",
                title="N+1 loop",
                file_path="app/repo.py",
                line_start=8,
                code_snippet="for u in users: load(u)",
                finding_metadata={"issue_domain": "performance"},
            )
            f_fp = AgentFinding(
                id="find-fp",
                task_id=task2.id,
                vulnerability_type="xss",
                severity="low",
                title="Rejected FP",
                file_path="app/ui.py",
                critic_verdict=CriticVerdict.REJECTED_FP,
            )
            f_other = AgentFinding(
                id="find-other",
                task_id=other_task.id,
                vulnerability_type="ssrf",
                severity="high",
                title="Other finding",
                file_path="other.py",
            )
            db.add_all([task1, task2, other_task, f1, f2, f3, f_fp, f_other])
            await db.commit()

        zip_src = tmp_path / "proj.zip"
        with zipfile.ZipFile(zip_src, "w") as zf:
            zf.writestr("requirements.txt", "PyYAML==5.3\nparamiko==3.3.0\n")
            zf.writestr("main.py", "import yaml\ndef parse(s):\n    return yaml.load(s)\n")
        await save_project_zip(proj.id, str(zip_src), "proj.zip", owner_id=owner.id)

        app = FastAPI()
        app.include_router(governance_ep.router, prefix="/api/v1/projects")

        async def override_db():
            async with factory() as session:
                yield session

        app.dependency_overrides[get_db] = override_db

        try:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                # Auth checks
                assert (
                    await client.get(f"/api/v1/projects/{proj.id}/suppressions")
                ).status_code == 401

                app.dependency_overrides[deps.get_current_user] = lambda: stranger
                assert (
                    await client.get(f"/api/v1/projects/{proj.id}/suppressions")
                ).status_code == 403
                assert (
                    await client.get(f"/api/v1/projects/{proj.id}/health-trend")
                ).status_code == 403
                assert (
                    await client.get(f"/api/v1/projects/{proj.id}/reachable-sca")
                ).status_code == 403

                # Viewer can read, cannot mutate suppressions
                app.dependency_overrides[deps.get_current_user] = lambda: viewer
                assert (
                    await client.get(f"/api/v1/projects/{proj.id}/suppressions")
                ).status_code == 200
                assert (
                    await client.post(
                        f"/api/v1/projects/{proj.id}/suppressions",
                        json={"fingerprint": "abc", "status": "wont_fix"},
                    )
                ).status_code == 403

                # Owner creates suppression from (task_id, finding_id); cross-project IDOR blocked
                app.dependency_overrides[deps.get_current_user] = lambda: owner
                idor = await client.post(
                    f"/api/v1/projects/{proj.id}/suppressions",
                    json={
                        "task_id": "task-other",
                        "finding_id": "find-other",
                        "status": "false_positive",
                    },
                )
                assert idor.status_code == 404

                created = await client.post(
                    f"/api/v1/projects/{proj.id}/suppressions",
                    json={
                        "task_id": "task-1",
                        "finding_id": "find-1",
                        "status": "accepted_risk",
                        "reason": "Mitigated at WAF",
                    },
                )
                assert created.status_code == 200, created.text
                rule = created.json()
                expected_fp = compute_finding_fingerprint(
                    {
                        "file_path": "app/db.py",
                        "vulnerability_type": "sql_injection",
                        "code_snippet": "cursor.execute(sql)",
                    }
                )
                assert rule["fingerprint"] == expected_fp

                # Health trend applies suppression across line-shifted finding in task-2
                trend_resp = await client.get(f"/api/v1/projects/{proj.id}/health-trend")
                assert trend_resp.status_code == 200, trend_resp.text
                points = trend_resp.json()["points"]
                assert [p["task_id"] for p in points] == ["task-1", "task-2"]
                assert points[0]["active_count"] == 0
                assert points[0]["suppressed_count"] == 1
                assert points[1]["active_count"] == 1
                assert points[1]["suppressed_count"] == 1
                assert points[1]["by_domain"] == {"security": 0, "quality": 0, "performance": 1}

                # Reachable SCA endpoint runs on ZIP workspace
                sca_resp = await client.get(f"/api/v1/projects/{proj.id}/reachable-sca")
                assert sca_resp.status_code == 200, sca_resp.text
                sca = sca_resp.json()
                by_cve = {f["cve_id"]: f for f in sca["findings"]}
                assert by_cve["CVE-2020-14343"]["reachability"] == "reachable_confirmed"
                assert by_cve["CVE-2023-48795"]["reachability"] == "unreachable_dependency"

                # Delete suppression restores active count
                del_resp = await client.delete(
                    f"/api/v1/projects/{proj.id}/suppressions/{rule['id']}"
                )
                assert del_resp.status_code == 200
                assert del_resp.json() == {"deleted": True, "id": rule["id"]}
                trend_after = (
                    await client.get(f"/api/v1/projects/{proj.id}/health-trend")
                ).json()["points"]
                assert trend_after[0]["active_count"] == 1
                assert trend_after[1]["active_count"] == 2
        finally:
            await engine.dispose()
