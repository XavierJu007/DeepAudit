"""Regression tests for Wave 8 review fixes (w8-rev-3 P1-1, P1-2, P2-1)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1 import api as v1_api
from app.api.v1.endpoints import config as config_api
from app.core.security import create_access_token
from app.db.base import Base
from app.db.session import get_db
from app.main import app as main_app
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    CriticVerdict,
    VerificationTier,
)
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine import persistence, variant_sweeper
from app.services.audit_engine.persistence_store.events_and_artifacts import (
    build_json_report,
    build_markdown_report,
)
from app.services.masking import (
    ExtraMaskPattern,
    MaskingPolicy,
    MaskingScope,
    mask_text,
    preview_masking,
    resolve_effective_policy,
)
from app.services.masking import policy as policy_mod

DUMMY_GHP_TOKEN = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
DUMMY_OPENAI_KEY = "sk-proj-W8TestSecretKey0123456789abcdef"
DUMMY_URL_SECRET = "https://svcuser:S3cr3tPassw0rd@git.internal.local/org/repo.git"


# ---------------------------------------------------------------------------
# P1-1: masking/policy.py optional/variable-length nested quantifier guard
# ---------------------------------------------------------------------------


class TestMaskingPolicyOptionalQuantifierGuard:
    @pytest.mark.parametrize(
        "pattern",
        [
            "([a-z]?[a-z])+!",
            "([a-z]?[a-z]?)+!",
            "([a-z]{0,1}[a-z]{0,1})+!",
            "([a-z]{,1}[a-z]{,1})+!",
            "(a?a?)+b",
            "(?:a?a?)+!",
            "([a-z]??[a-z])+!",
            "([a-z]?+[a-z])+!",
            "([a-z]{0,2}[a-z])+!",
            "([a-z]{1,2}[a-z])+!",
            "([a-z]{2}[a-z])+!",
            "([a-z]?[a-z]){2}!",
            "([a-z]{0,1}[a-z]){1,3}!",
            "((a?b)?)+!",
            "(?i:a?a?)+!",
            "(?P<tok>a?a?)+!",
            ".*.*!",
            "a*a*a*a*a*a*!",
        ],
    )
    def test_rejects_optional_and_ambiguous_nested_quantifier_patterns(self, pattern: str) -> None:
        with pytest.raises(ValidationError, match="nested quantifiers"):
            ExtraMaskPattern(kind="bad_opt", pattern=pattern)

    @pytest.mark.parametrize(
        "pattern",
        [
            r"EMP-\d{6}",
            r"(?:foo|bar)-\d{4}",
            r"(?:foo|bar)?-\d{4}",
            r"(?:https?://)?[a-z0-9.-]+\.internal",
            r"[A-Z]+_[0-9]+",
            r"([a-z]{1}[0-9]{1})+",
            r"([a-z]{1,1}[0-9]{1,1})+",
            r"a{²}",
        ],
    )
    def test_allows_legitimate_non_ambiguous_masking_patterns(self, pattern: str) -> None:
        item = ExtraMaskPattern(kind="good_opt", pattern=pattern)
        assert item.pattern == pattern

    def test_custom_regex_preview_and_masking_work_for_safe_optional_pattern(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_ALLOW_CUSTOM_REGEX", True)
        policy, enforcement, _ = resolve_effective_policy(
            {
                "extraPatterns": [
                    {"kind": "internal_host", "pattern": r"(?:https?://)?[a-z0-9.-]+\.internal"}
                ]
            }
        )
        assert enforcement.allow_custom_regex is True
        assert isinstance(policy, MaskingPolicy)
        scope = MaskingScope()
        masked, hits = mask_text("endpoint=https://vault.internal/v1", policy, scope)
        assert "vault.internal" not in masked
        assert any(h.by == "extra:internal_host" for h in hits)
        assert scope.restore_text(masked) == "endpoint=https://vault.internal/v1"

        preview = preview_masking(
            "endpoint=http://auth.internal/login",
            {
                "extraPatterns": [
                    {"kind": "internal_host", "pattern": r"(?:https?://)?[a-z0-9.-]+\.internal"}
                ]
            },
        )
        assert preview.roundtrip_ok is True
        assert "auth.internal" not in preview.masked

    @pytest.mark.asyncio
    async def test_masking_preview_endpoint_rejects_optional_nested_quantifiers(self) -> None:
        fake_user = SimpleNamespace(id="w8-member", is_active=True)
        db = AsyncMock()
        db.execute.return_value = MagicMock()
        db.execute.return_value.scalar_one_or_none.return_value = None
        main_app.dependency_overrides[get_db] = lambda: db
        main_app.dependency_overrides[config_api.deps.get_current_user] = lambda: fake_user
        try:
            transport = httpx.ASGITransport(app=main_app)
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://test",
                headers={"Authorization": f"Bearer {create_access_token('w8-member')}"},
            ) as client:
                resp = await client.post(
                    "/api/v1/config/masking-preview",
                    json={
                        "text": "a" * 18 + "?",
                        "maskingConfig": {
                            "extraPatterns": [{"kind": "bad", "pattern": "([a-z]?[a-z]?)+!"}]
                        },
                    },
                )
                assert resp.status_code == 422
        finally:
            main_app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# P2-1: variant_sweeper.py adjacent-unbounded-quantifier guard
# ---------------------------------------------------------------------------


class TestVariantSweeperAdjacentUnboundedGuard:
    @pytest.mark.parametrize(
        "pattern",
        [
            ".*.*!",
            "a*a*a*a*a*a*!",
            "a+b*",
            "[a-z]+[a-z]+",
            r"\w+\w+",
            "a{1,}a{1,}",
            "a{2,}b{2,}",
            "([a-z]?[a-z])+!",
            "([a-z]?[a-z]?)+!",
            "([a-z]{0,1}[a-z]{0,1})+!",
            "([a-z]{,1}[a-z]{,1})+!",
            "(a?a?)+b",
            "(?:a?a?)+!",
        ],
    )
    def test_rejects_adjacent_unbounded_and_nested_optional_patterns(self, pattern: str) -> None:
        with pytest.raises(ValueError, match="unsafe nested quantifiers"):
            variant_sweeper.validate_custom_pattern(pattern)

    @pytest.mark.parametrize(
        ("pattern", "expected_ast_grep"),
        [
            (r"\b(?:execute|raw)\s*\(", False),
            (r"os\.system\s*\(", False),
            (r"subprocess\.Popen\([^)]*shell\s*=\s*True", False),
            (r"SELECT.*FROM.*WHERE", False),
            (r"(?:foo|bar)?-\d{4}", False),
            (r"(?:https?://)?[a-z0-9.-]+\.internal", False),
            (r"obj\{\}", False),
            ("eval($ARG)", True),
            ("db.execute($SQL, $$$)", True),
            ("*$PTR", True),
        ],
    )
    def test_allows_legitimate_search_and_ast_grep_patterns(
        self, pattern: str, expected_ast_grep: bool
    ) -> None:
        cleaned, is_ast_grep = variant_sweeper.validate_custom_pattern(pattern)
        assert cleaned == pattern
        assert is_ast_grep is expected_ast_grep

    def test_sweep_workspace_variants_runs_safe_pattern_and_rejects_adjacent_star(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "svc.py").write_text(
            "def run(cmd):\n    return os.system(cmd)\n",
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="unsafe nested quantifiers"):
            variant_sweeper.validate_custom_pattern(".*.*!")

        engine, matches = variant_sweeper.sweep_workspace_variants(
            tmp_path,
            pattern=r"os\.system\s*\(",
            is_ast_grep_pattern=False,
            project_id="proj-1",
            project_name="Proj 1",
            origin_project_id="proj-other",
            origin_file_path=None,
            origin_line_start=None,
            origin_line_end=None,
        )
        assert engine == "regex_index"
        assert len(matches) == 1
        assert "os.system(cmd)" in matches[0].snippet


# ---------------------------------------------------------------------------
# P1-2: events_and_artifacts.py JSON & Markdown report secret redaction
# ---------------------------------------------------------------------------


def _sample_task(*, commit_sha: str = "0123456789abcdef0123456789abcdef01234567") -> AgentTask:
    now = datetime(2027, 1, 2, 0, 0, 0, tzinfo=UTC)
    return SimpleNamespace(
        id="task-w8-report-1",
        project_id=None,
        engine_version="v2",
        engine_mode="deep_joern",
        audit_profile="deep",
        audit_plan={"audit_domain": "security"},
        repo_stats={},
        attack_surface_summary={},
        agent_config={},
        target_files=None,
        status=AgentTaskStatus.COMPLETED,
        security_score=75.0,
        analyzed_files=5,
        slices_total=1,
        slices_completed=1,
        signals_total=1,
        signals_triaged=1,
        total_iterations=3,
        tool_calls_count=4,
        tokens_used=100,
        tokens_prompt=60,
        tokens_completion=40,
        tokens_cached=0,
        estimated_cost_usd=0.01,
        started_at=now,
        completed_at=now,
        error_message=None,
        commit_sha=commit_sha,
        provenance={"commit_sha": commit_sha, "source": "git"},
    )  # type: ignore[return-value]


def _sample_finding_with_secrets() -> AgentFinding:
    multiline_json_snippet = (
        f'{{\n  "github_token": "{DUMMY_GHP_TOKEN}",\n  "openai_key": "{DUMMY_OPENAI_KEY}"\n}}'
    )
    return SimpleNamespace(
        id="finding-w8-1",
        task_id="task-w8-report-1",
        vulnerability_type="hardcoded_secret",
        severity="high",
        original_severity="high",
        cwe_id="CWE-798",
        title=f"Hardcoded GitHub token {DUMMY_GHP_TOKEN} in auth.py",
        description=f"Exposed token {DUMMY_GHP_TOKEN} and remote {DUMMY_URL_SECRET}",
        file_path="src/auth_token.py",
        line_start=12,
        line_end=16,
        code_snippet=multiline_json_snippet,
        status="confirmed",
        is_verified=True,
        verification_tier=VerificationTier.TIER_A_POC,
        hard_gate_passed=True,
        critic_verdict=CriticVerdict.ACCEPTED,
        critic_confidence=0.95,
        critic_reasoning=f"Verified live credential pattern {DUMMY_GHP_TOKEN}",
        evidence_chain=[
            {
                "step": 1,
                "role": "source",
                "file_path": "src/auth_token.py",
                "line_start": 12,
                "symbol": "get_token",
                "explanation": f"Loaded literal {DUMMY_GHP_TOKEN}",
                "code_snippet": f'TOKEN = "{DUMMY_GHP_TOKEN}"',
            },
            {
                "step": 2,
                "role": "sink",
                "file_path": "src/client.py",
                "line_start": 28,
                "symbol": "send_request",
                "explanation": f"Forwarded {DUMMY_OPENAI_KEY} in header",
                "code_snippet": multiline_json_snippet,
            },
        ],
        counter_evidence=None,
        attack_preconditions=f"Attacker reads config containing {DUMMY_GHP_TOKEN}",
        suggestion=f"Revoke {DUMMY_GHP_TOKEN} and rotate {DUMMY_OPENAI_KEY}",
        fix_code=f"-TOKEN = '{DUMMY_GHP_TOKEN}'\n+TOKEN = os.environ['GITHUB_TOKEN']",
        finding_metadata={
            "issue_domain": "security",
            "translations": {
                "zh": {
                    "title": f"硬编码凭据 {DUMMY_GHP_TOKEN}",
                    "description": f"泄露令牌 {DUMMY_GHP_TOKEN}",
                    "critic_reasoning": f"已确认包含 {DUMMY_OPENAI_KEY}",
                    "suggestion": f"吊销 {DUMMY_GHP_TOKEN}",
                    "evidence_explanations": [
                        f"读取明文 {DUMMY_GHP_TOKEN}",
                        f"发送至远端 {DUMMY_OPENAI_KEY}",
                    ],
                }
            },
        },
        verification_result={},
    )  # type: ignore[return-value]


class TestJsonAndMarkdownReportSecretRedaction:
    def test_json_and_markdown_reports_redact_all_secrets_and_preserve_structure(self) -> None:
        task = _sample_task(commit_sha=f"sha-{DUMMY_GHP_TOKEN}")
        finding = _sample_finding_with_secrets()
        project_name = f"SecretRepo ({DUMMY_GHP_TOKEN})"

        json_rep = build_json_report(task, project_name, [finding])
        dumped_json = json.dumps(json_rep, ensure_ascii=False)
        for secret in (DUMMY_GHP_TOKEN, DUMMY_OPENAI_KEY, "S3cr3tPassw0rd"):
            assert secret not in dumped_json

        assert json_rep["report_metadata"]["project_name"] == "SecretRepo ([REDACTED])"
        f_out = json_rep["findings"][0]
        assert "[REDACTED]" in f_out["title"]
        assert "[REDACTED]" in f_out["description"]
        assert "[REDACTED]" in f_out["critic_reasoning"]
        assert "[REDACTED]" in f_out["attack_preconditions"]
        assert "[REDACTED]" in f_out["suggestion"]
        assert "[REDACTED]" in f_out["fix_code"]
        assert "\n" in f_out["code_snippet"]  # Multiline snippet formatting preserved
        assert len(f_out["evidence_chain"]) == 2
        assert f_out["evidence_chain"][0]["symbol"] == "get_token"
        assert "[REDACTED]" in f_out["evidence_chain"][0]["explanation"]
        assert "[REDACTED]" in f_out["evidence_chain"][0]["code_snippet"]
        assert "\n" in f_out["evidence_chain"][1]["code_snippet"]

        # Persistence facade exports match identically
        assert (
            persistence.build_json_report(task, project_name, [finding])["findings"]
            == json_rep["findings"]
        )

        for locale in ("en", "zh"):
            md_rep = build_markdown_report(task, project_name, [finding], locale=locale)
            for secret in (DUMMY_GHP_TOKEN, DUMMY_OPENAI_KEY, "S3cr3tPassw0rd"):
                assert secret not in md_rep
            assert md_rep.startswith("# ShadowLens ")
            assert "SecretRepo ([REDACTED])" in md_rep
            assert "sha-[REDACTED]" in md_rep
            assert "### 1. [HIGH]" in md_rep
            assert "`src/auth_token.py:12`" in md_rep
            assert "`get_token`" in md_rep
            assert "```diff" in md_rep
            assert "[REDACTED]" in md_rep

    def test_empty_findings_markdown_still_redacts_project_name_and_commit_sha(self) -> None:
        task = _sample_task(commit_sha=f"bad-{DUMMY_GHP_TOKEN}")
        project_name = f"LeakyProj-{DUMMY_GHP_TOKEN}"
        md_rep = build_markdown_report(task, project_name, [], locale="en")
        assert DUMMY_GHP_TOKEN not in md_rep
        assert "LeakyProj-[REDACTED]" in md_rep
        assert "bad-[REDACTED]" in md_rep

    def test_legitimate_markdown_and_json_content_is_not_corrupted(self) -> None:
        clean_sha = "abcdef0123456789abcdef0123456789abcdef01"
        task = _sample_task(commit_sha=clean_sha)
        finding = SimpleNamespace(
            id="finding-clean-1",
            task_id="task-w8-report-1",
            vulnerability_type="sql_injection",
            severity="high",
            original_severity="high",
            cwe_id="CWE-89",
            title="SQL Injection in `get_token` handler",
            description=None,
            file_path="src/auth_token.py",
            line_start=5,
            line_end=7,
            code_snippet="cursor.execute('SELECT * FROM users WHERE id=' + user_id)",
            status="confirmed",
            is_verified=False,
            verification_tier=VerificationTier.TIER_C_STATIC,
            hard_gate_passed=True,
            critic_verdict=CriticVerdict.ACCEPTED,
            critic_confidence=0.8,
            critic_reasoning=None,
            evidence_chain=[],
            counter_evidence=None,
            attack_preconditions=None,
            suggestion="Use parameterized queries.",
            fix_code=None,
            finding_metadata={"issue_domain": "security"},
            verification_result={},
        )  # type: ignore[return-value]

        json_rep = build_json_report(task, "CleanRepo", [finding])  # type: ignore[list-item]
        f_out = json_rep["findings"][0]
        assert f_out["title"] == "SQL Injection in `get_token` handler"
        assert f_out["description"] is None
        assert f_out["critic_reasoning"] is None
        assert f_out["attack_preconditions"] is None
        assert f_out["fix_code"] is None

        md_rep = build_markdown_report(task, "CleanRepo", [finding], locale="en")  # type: ignore[list-item]
        assert "# ShadowLens Security Audit Report — CleanRepo" in md_rep
        assert f"- **Commit SHA**: `{clean_sha}`" in md_rep
        assert "### 1. [HIGH] SQL Injection in `get_token` handler" in md_rep
        assert "cursor.execute('SELECT * FROM users WHERE id=' + user_id)" in md_rep
        assert "**Remediation**: Use parameterized queries." in md_rep

    @pytest.mark.asyncio
    async def test_http_export_json_and_markdown_redact_real_orm_secrets(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SHADOWLENS_SUPPRESSION_DIR", str(tmp_path / "suppressions"))
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        owner = User(
            id=str(uuid4()),
            email="w8-owner@example.com",
            hashed_password="x",
            is_active=True,
            is_superuser=False,
        )
        project = Project(
            id=f"proj-{uuid4().hex[:8]}",
            name=f"Proj-{DUMMY_GHP_TOKEN}",
            owner_id=owner.id,
            source_type="zip",
            repository_type="local",
        )
        task_id = f"task-{uuid4().hex[:12]}"
        task = AgentTask(
            id=task_id,
            project_id=project.id,
            created_by=owner.id,
            status=AgentTaskStatus.COMPLETED,
            engine_version="v2",
            engine_mode="standard",
            audit_profile="deep",
            audit_plan={"audit_domain": "security"},
            commit_sha=f"sha-{DUMMY_GHP_TOKEN}",
            security_score=70.0,
            analyzed_files=2,
            total_files=2,
            completed_at=datetime(2027, 1, 2, 1, 0, tzinfo=UTC),
        )
        finding = AgentFinding(
            id=f"find-{uuid4().hex[:8]}",
            task_id=task_id,
            vulnerability_type="hardcoded_secret",
            severity="high",
            cwe_id="CWE-798",
            title=f"Secret leak {DUMMY_GHP_TOKEN}",
            description=f"Desc {DUMMY_OPENAI_KEY}",
            file_path="app/config.py",
            line_start=4,
            line_end=4,
            code_snippet=f'GH_TOKEN = "{DUMMY_GHP_TOKEN}"',
            critic_reasoning=f"Confirmed {DUMMY_GHP_TOKEN}",
            attack_preconditions=f"Reads {DUMMY_GHP_TOKEN}",
            suggestion=f"Rotate {DUMMY_GHP_TOKEN}",
            fix_code=f"-GH_TOKEN = '{DUMMY_GHP_TOKEN}'\n+GH_TOKEN = ''",
            evidence_chain=[
                {
                    "step": 1,
                    "role": "sink",
                    "file_path": "app/config.py",
                    "line_start": 4,
                    "symbol": "load_cfg",
                    "explanation": f"Uses {DUMMY_GHP_TOKEN}",
                    "code_snippet": f'GH_TOKEN = "{DUMMY_GHP_TOKEN}"',
                }
            ],
            is_verified=True,
            verification_tier=VerificationTier.TIER_A_POC,
            critic_verdict=CriticVerdict.ACCEPTED,
            finding_metadata={"issue_domain": "security"},
        )
        async with session_factory() as db:
            db.add_all([owner, project, task, finding])
            await db.commit()

        test_app = FastAPI()
        test_app.include_router(v1_api.api_router, prefix="/api/v1")

        async def override_db():
            async with session_factory() as db:
                yield db

        test_app.dependency_overrides[get_db] = override_db
        test_app.dependency_overrides[deps.get_current_user] = lambda: owner
        try:
            transport = httpx.ASGITransport(app=test_app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                json_resp = await client.get(f"/api/v1/agent-tasks/{task_id}/export?format=json")
                assert json_resp.status_code == 200
                assert DUMMY_GHP_TOKEN not in json_resp.text
                assert DUMMY_OPENAI_KEY not in json_resp.text
                assert json_resp.json()["report_metadata"]["project_name"] == "Proj-[REDACTED]"

                md_resp = await client.get(
                    f"/api/v1/agent-tasks/{task_id}/export?format=markdown&locale=en"
                )
                assert md_resp.status_code == 200
                assert DUMMY_GHP_TOKEN not in md_resp.text
                assert DUMMY_OPENAI_KEY not in md_resp.text
                assert "Proj-[REDACTED]" in md_resp.text
                assert "sha-[REDACTED]" in md_resp.text
        finally:
            test_app.dependency_overrides.clear()
            await engine.dispose()
