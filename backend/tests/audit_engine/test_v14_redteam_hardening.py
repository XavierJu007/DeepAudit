"""Synthetic regression tests for general v14.1 red-team engine hardening."""

from __future__ import annotations

import builtins
import json
import sys
from contextlib import AsyncExitStack
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api.v1.endpoints.agent_tasks import (
    AgentFindingResponse,
    _serialize_finding,
    get_agent_finding,
    list_agent_findings,
)
from app.db.base import Base
from app.models.agent_task import AgentFinding, AgentTask, AgentTaskStatus, VerificationTier
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine.agents.orchestrator import (
    AuditOrchestrator,
    _extract_truth_anomalies,
)
from app.services.audit_engine.agents.slicer import RiskWeightedSlicer
from app.services.audit_engine.blackboard import AuditBlackboard
from app.services.audit_engine.blackboard.models import SastSignal
from app.services.audit_engine.framework_truth import (
    extract_framework_truth,
    format_truth_prompt_digest,
)
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.persistence import sync_pipeline_state
from app.services.audit_engine.pipeline import (
    AuditCoverage,
    AuditPipelineConfig,
    AuditPipelineResult,
    AuditUsage,
)
from app.services.audit_engine.vuln_db.scanner import scan_code_with_offline_db


def _write(root: Path, rel_path: str, content: str) -> Path:
    path = root / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _make_finding_row(**overrides) -> AgentFinding:
    base = {
        "id": "finding-1",
        "task_id": "task-1",
        "vulnerability_type": "xss",
        "severity": "high",
        "title": "Synthetic unescaped output",
        "description": "Synthetic description",
        "file_path": "app/templates/view.jinja2",
        "line_start": 4,
        "line_end": 4,
        "status": "needs_review",
        "is_verified": False,
        "has_poc": False,
        "verification_tier": VerificationTier.UNVERIFIED,
        "created_at": datetime.now(UTC),
    }
    base.update(overrides)
    return AgentFinding(**base)


def test_finding_response_exposes_and_redacts_finding_metadata() -> None:
    raw_meta = {
        "candidate_id": "cand-1",
        "confirmation_state": "needs_review",
        "patch_verification": {"status": "verified", "tests_passed": True},
        "triage_reason": "Reviewed with Authorization: Bearer sk-secret-token-value",
        "api_key": "super-secret-api-key",
        "blind_repro": {
            "verdict": "inconclusive",
            "staging_credentials": {"password": "live-password"},
            "http_transcript": [
                {
                    "request": {
                        "headers": {"Authorization": "Bearer secret-jwt-123"},
                    }
                }
            ],
        },
    }
    row = _make_finding_row(finding_metadata=raw_meta)
    serialized = _serialize_finding(row)

    assert isinstance(serialized, AgentFindingResponse)
    meta = serialized.finding_metadata
    assert meta is not None
    assert meta["confirmation_state"] == "needs_review"
    assert meta["patch_verification"] == {"status": "verified", "tests_passed": True}
    assert "sk-secret-token-value" not in json.dumps(meta)
    assert "super-secret-api-key" not in json.dumps(meta)
    assert "live-password" not in json.dumps(meta)
    assert "secret-jwt-123" not in json.dumps(meta)
    assert "staging_credentials" not in meta["blind_repro"]
    assert meta["api_key"] == "[REDACTED]"

    # Empty metadata serializes as None.
    assert _serialize_finding(_make_finding_row(finding_metadata=None)).finding_metadata is None
    assert _serialize_finding(_make_finding_row(finding_metadata={})).finding_metadata is None


@pytest.mark.asyncio
async def test_finding_endpoints_return_redacted_metadata() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    async with session_factory() as db:
        owner = User(
            id="user-1",
            email="owner@example.com",
            username="owner",
            hashed_password="hash",
            role="admin",
            is_active=True,
        )
        project = Project(id="proj-1", name="Synthetic", owner_id=owner.id)
        task = AgentTask(
            id="task-1",
            project_id=project.id,
            created_by=owner.id,
            status=AgentTaskStatus.COMPLETED,
        )
        finding = _make_finding_row(
            id="f-1",
            task_id=task.id,
            finding_metadata={
                "confirmation_state": "confirmed",
                "patch_verification": {"status": "failed"},
                "triage_reason": "Verified fix; token=ghp_supersecret12345",
                "secret": "do-not-leak",
            },
        )
        db.add_all([owner, project, task, finding])
        await db.commit()

        listed = await list_agent_findings(
            task_id=task.id,
            skip=0,
            limit=50,
            db=db,
            current_user=owner,
        )
        assert len(listed) == 1
        assert listed[0].finding_metadata is not None
        assert listed[0].finding_metadata["confirmation_state"] == "confirmed"
        assert listed[0].finding_metadata["patch_verification"] == {"status": "failed"}
        assert "ghp_supersecret12345" not in listed[0].finding_metadata["triage_reason"]
        assert listed[0].finding_metadata["secret"] == "[REDACTED]"

        detail = await get_agent_finding(
            task_id=task.id,
            finding_id=finding.id,
            db=db,
            current_user=owner,
        )
        assert detail.finding_metadata == listed[0].finding_metadata

    await engine.dispose()


def test_framework_truth_detects_permissive_cors_across_echo_gin_express(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "services/echo_default.go",
        """package services
import (
    "github.com/labstack/echo/v4"
    "github.com/labstack/echo/v4/middleware"
)
func NewEcho() *echo.Echo {
    e := echo.New()
    e.Use(
        middleware.Recover(),
        middleware.CORS(),
    )
    return e
}
""",
    )
    _write(
        tmp_path,
        "services/echo_restricted.go",
        """package services
import (
    "github.com/labstack/echo/v4"
    "github.com/labstack/echo/v4/middleware"
)
func NewRestrictedEcho() *echo.Echo {
    e := echo.New()
    e.Use(middleware.CORSWithConfig(middleware.CORSConfig{
        AllowOrigins: []string{"https://app.example.com"},
        AllowCredentials: true,
    }))
    return e
}
""",
    )
    _write(
        tmp_path,
        "services/echo_creds.go",
        """package services
import (
    "github.com/labstack/echo/v4"
    "github.com/labstack/echo/v4/middleware"
)
func NewCredEcho() *echo.Echo {
    e := echo.New()
    e.Use(middleware.CORSWithConfig(middleware.CORSConfig{
        AllowOrigins: []string{"*"},
        AllowCredentials: true,
    }))
    return e
}
""",
    )
    _write(
        tmp_path,
        "services/gin_default.go",
        """package services
import (
    "github.com/gin-contrib/cors"
    "github.com/gin-gonic/gin"
)
func NewGin() *gin.Engine {
    r := gin.New()
    r.Use(cors.Default())
    return r
}
""",
    )
    _write(
        tmp_path,
        "services/gin_creds.go",
        """package services
import (
    "github.com/gin-contrib/cors"
    "github.com/gin-gonic/gin"
)
func NewCredGin() *gin.Engine {
    r := gin.New()
    r.Use(cors.New(cors.Config{
        AllowAllOrigins: true,
        AllowCredentials: true,
    }))
    return r
}
""",
    )
    _write(
        tmp_path,
        "web/express_wildcard.js",
        """const express = require('express');
const cors = require('cors');
const app = express();
app.use(cors({ origin: '*', credentials: true }));
""",
    )
    _write(
        tmp_path,
        "web/express_restricted.js",
        """const express = require('express');
const cors = require('cors');
const app = express();
app.use(cors({ origin: 'https://portal.example.com', credentials: true }));
""",
    )

    table = extract_framework_truth(tmp_path)

    def _find_facts(file_path: str, key: str):
        return [f for f in table.config_facts if f.file_path == file_path and f.key == key]

    echo_def = _find_facts("services/echo_default.go", "echo.cors.allow_origins")
    assert len(echo_def) == 1
    assert echo_def[0].value_masked == "*"
    assert echo_def[0].is_secret is False
    assert echo_def[0].line_start == 10
    assert table.feature_flags["echo.cors.permissive_default"]["enabled"] is True
    assert table.feature_flags["echo.cors.permissive_default"]["kind"] == "feature"

    assert _find_facts("services/echo_restricted.go", "echo.cors.allow_origins") == []

    echo_creds = _find_facts("services/echo_creds.go", "echo.cors.allow_credentials")
    assert len(echo_creds) == 1 and echo_creds[0].raw_bool is True
    assert table.feature_flags["echo.cors.wildcard_credentials"]["enabled"] is True

    gin_def = _find_facts("services/gin_default.go", "gin.cors.allow_origins")
    assert len(gin_def) == 1
    assert gin_def[0].value_masked == "*"
    assert gin_def[0].is_secret is False
    assert gin_def[0].line_start == 8
    assert table.feature_flags["gin.cors.permissive_default"]["enabled"] is True
    assert any(
        r.framework == "gin" and r.expression == "cors.Default()" and not r.auth_required
        for r in table.filter_rules
    )

    gin_creds = _find_facts("services/gin_creds.go", "gin.cors.allow_credentials")
    assert len(gin_creds) == 1 and gin_creds[0].raw_bool is True
    assert table.feature_flags["gin.cors.wildcard_credentials"]["enabled"] is True

    expr_origins = _find_facts("web/express_wildcard.js", "express.cors.allow_origins")
    expr_creds = _find_facts("web/express_wildcard.js", "express.cors.allow_credentials")
    assert len(expr_origins) == 1 and expr_origins[0].value_masked == "*"
    assert expr_origins[0].is_secret is False and expr_origins[0].line_start == 4
    assert len(expr_creds) == 1 and expr_creds[0].raw_bool is True
    assert table.feature_flags["express.cors.wildcard_credentials"]["enabled"] is True
    assert table.feature_flags["express.cors.wildcard_credentials"]["kind"] == "feature"
    assert table.feature_flags["express.cors"]["enabled"] is True

    assert _find_facts("web/express_restricted.js", "express.cors.allow_origins") == []
    assert _find_facts("web/express_restricted.js", "express.cors.allow_credentials") == []

    digest = format_truth_prompt_digest(table)
    assert "echo.cors.allow_origins = *" in digest
    assert "gin.cors.allow_origins = *" in digest
    assert "express.cors.allow_origins = *" in digest
    anomalies = set(_extract_truth_anomalies(table))
    assert {
        "services/echo_default.go",
        "services/echo_creds.go",
        "services/gin_default.go",
        "services/gin_creds.go",
        "web/express_wildcard.js",
    } <= anomalies


def test_offline_scanner_detects_template_xss_and_headless_browser_scheme(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "templates/card.jinja",
        """<div>{{ payload|safe }}</div>
{# {{ ignored|safe }} #}
""",
    )
    _write(
        tmp_path,
        "templates/macro.jinja2",
        """{% macro link(target, label) %}
<a href={{ target }}>{{ label }}</a>
<a href="{{ target }}">{{ label }}</a>
{% endmacro %}
""",
    )
    _write(
        tmp_path,
        "templates/widget.j2",
        """<span>{{ Markup(raw_badge) }}</span>
<!-- {{ Markup(commented_out) }} -->
""",
    )
    _write(
        tmp_path,
        "templates/page.html",
        """<img
  src={{ avatar_url }}
/>
""",
    )
    _write(
        tmp_path,
        "services/renderer_vuln.py",
        """def fetch_page(target_url):
    return target_url

def run_job(page, driver, user_url):
    page.goto(user_url)
    driver.get(user_url)
    fetch_page(user_url)
    page.goto("https://example.com/static")
""",
    )
    _write(
        tmp_path,
        "services/renderer_safe.py",
        """from urllib.parse import urlparse

def run_safe(page, user_url):
    parsed = urlparse(user_url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("blocked scheme")
    page.goto(user_url)
""",
    )
    _write(
        tmp_path,
        "web/capture.js",
        """async function capture(page, target) {
  await page.goto(target);
}
""",
    )
    _write(
        tmp_path,
        "cmd/snap.go",
        """package cmd
func FetchPage(url string) error { return nil }
func Capture(page Page, target string) {
    page.Navigate(target)
    _ = FetchPage(target)
}
""",
    )

    hits = scan_code_with_offline_db(tmp_path)
    by_file_line_cwe = {(h["file_path"], h["line"], h["cwe_id"]): h for h in hits}

    # Template XSS hits and negative controls
    assert by_file_line_cwe[("templates/card.jinja", 1, "CWE-79")]["pattern_id"] == (
        "template-xss-safe-filter"
    )
    assert ("templates/card.jinja", 2, "CWE-79") not in by_file_line_cwe
    assert by_file_line_cwe[("templates/macro.jinja2", 2, "CWE-79")]["pattern_id"] == (
        "template-xss-unquoted-macro-attr"
    )
    assert ("templates/macro.jinja2", 3, "CWE-79") not in by_file_line_cwe
    assert by_file_line_cwe[("templates/widget.j2", 1, "CWE-79")]["pattern_id"] == (
        "template-xss-markup-call"
    )
    assert ("templates/widget.j2", 2, "CWE-79") not in by_file_line_cwe
    assert by_file_line_cwe[("templates/page.html", 2, "CWE-79")]["pattern_id"] == (
        "template-xss-unquoted-macro-attr"
    )

    # Headless browser unvalidated URL scheme hits and negative controls
    assert ("services/renderer_vuln.py", 1, "CWE-22") not in by_file_line_cwe
    assert ("services/renderer_vuln.py", 5, "CWE-22") in by_file_line_cwe
    assert ("services/renderer_vuln.py", 6, "CWE-22") in by_file_line_cwe
    assert ("services/renderer_vuln.py", 7, "CWE-22") in by_file_line_cwe
    assert ("services/renderer_vuln.py", 8, "CWE-22") not in by_file_line_cwe
    assert ("services/renderer_safe.py", 7, "CWE-22") not in by_file_line_cwe
    assert ("web/capture.js", 2, "CWE-22") in by_file_line_cwe
    assert ("cmd/snap.go", 2, "CWE-22") not in by_file_line_cwe
    assert ("cmd/snap.go", 4, "CWE-22") in by_file_line_cwe
    assert ("cmd/snap.go", 5, "CWE-22") in by_file_line_cwe


@pytest.mark.parametrize("profile", ["deep", "standard", "quick"])
def test_slicer_keeps_jinja_templates_with_offline_signals(tmp_path: Path, profile: str) -> None:
    _write(tmp_path, "app/main.py", "def handle():\n    return 'ok'\n")
    _write(tmp_path, "templates/card.jinja", "<div>{{ val|safe }}</div>\n")
    _write(tmp_path, "templates/macro.jinja2", "<a href={{ target }}>x</a>\n")
    _write(tmp_path, "templates/badge.j2", "<span>{{ Markup(raw) }}</span>\n")

    signals = [
        SastSignal(
            signal_id="sig-jinja-med",
            tool_name="offline_vuln_db",
            rule_id="template-xss-unquoted-macro-attr",
            cwe_id="CWE-79",
            severity="medium",
            file_path="templates/macro.jinja2",
            line_start=1,
            line_end=1,
            message="Unquoted attr",
            cluster_key="CWE-79:templates/macro.jinja2",
        ),
        SastSignal(
            signal_id="sig-jinja-low",
            tool_name="offline_vuln_db",
            rule_id="template-xss-note",
            cwe_id="CWE-79",
            severity="low",
            file_path="templates/card.jinja",
            line_start=1,
            line_end=1,
            message="Low template signal",
            cluster_key="CWE-79:templates/card.jinja",
        ),
    ]
    recon_model = {
        "offline_hits": [
            {"file_path": "templates/badge.j2", "severity": "high"},
            {"file_path": "templates/macro.jinja2", "severity": "medium"},
            {"file_path": "templates/card.jinja", "severity": "low"},
        ]
    }
    db_path = tmp_path / "index.sqlite"
    with CodeIndex(tmp_path, db_path) as index:
        index.build()
        slices = RiskWeightedSlicer(profile).plan(
            index,
            signals,
            recon_model=recon_model,
        )

    active_files = {path for sl in slices if sl.status == "pending" for path in sl.target_files}
    assert "templates/macro.jinja2" in active_files
    assert "templates/card.jinja" in active_files
    if profile != "quick":
        assert "templates/badge.j2" in active_files


@pytest.mark.asyncio
async def test_orchestrator_baseline_and_persistence_wire_code_stats(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    _write(repo, "backend/app.py", "def ok():\n    return 1\n")
    _write(repo, "frontend/Widget.tsx", "export const Widget = () => <div />;\n")

    cfg = AuditPipelineConfig(
        task_id="task-cs-1",
        project_root=repo,
        use_sandbox=False,
        use_offline_vuln_db=False,
    )
    orch = AuditOrchestrator(cfg, llm_service=MagicMock())
    orch.board = AuditBlackboard("task-cs-1", scratch)
    async with AsyncExitStack() as stack:
        await orch._baseline(stack, scratch)

    code_stats = orch.repo_stats.get("code_stats")
    assert isinstance(code_stats, dict)
    assert code_stats["available"] is True
    assert code_stats["total_lines"] >= 3
    assert code_stats["backend_lines"] >= 2
    assert code_stats["frontend_lines"] >= 1

    # Missing optional module during parallel authoring degrades cleanly without raising.
    real_import = builtins.__import__

    def _missing_code_stats(name, *args, **kwargs):
        if name == "app.services.code_stats":
            raise ModuleNotFoundError("not yet created", name="app.services.code_stats")
        return real_import(name, *args, **kwargs)

    orch2 = AuditOrchestrator(cfg, llm_service=MagicMock())
    scratch2 = tmp_path / "scratch2"
    scratch2.mkdir()
    orch2.board = AuditBlackboard("task-cs-1", scratch2)
    monkeypatch.delitem(sys.modules, "app.services.code_stats", raising=False)
    monkeypatch.setattr(builtins, "__import__", _missing_code_stats)
    async with AsyncExitStack() as stack:
        await orch2._baseline(stack, scratch2)
    assert "code_stats" not in orch2.repo_stats

    # Persistence mirrors repo_stats["code_stats"] into task.attack_surface_summary["code_stats"].
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    async with session_factory() as db:
        owner = User(
            id="owner-cs",
            email="cs@example.com",
            username="cs",
            hashed_password="h",
            role="admin",
            is_active=True,
        )
        proj = Project(id="proj-cs", name="CS", owner_id=owner.id)
        task = AgentTask(
            id="task-cs-1",
            project_id=proj.id,
            created_by=owner.id,
            status=AgentTaskStatus.RUNNING,
        )
        db.add_all([owner, proj, task])
        await db.commit()

    snapshot = AuditPipelineResult(
        task_id="task-cs-1",
        status="completed",
        phase="reporting",
        repo_stats={"languages": {"python": 1}, "total_files": 2, "code_stats": code_stats},
        blackboard_notes={},
        slices=[],
        signals=[],
        findings=[],
        agent_nodes=[],
        coverage=AuditCoverage(),
        usage=AuditUsage(),
        warnings=[],
    )
    await sync_pipeline_state(session_factory, "task-cs-1", snapshot)

    async with session_factory() as db:
        saved = await db.get(AgentTask, "task-cs-1")
        assert saved is not None
        assert saved.attack_surface_summary is not None
        assert saved.attack_surface_summary["code_stats"] == code_stats

    await engine.dispose()
