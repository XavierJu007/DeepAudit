"""Unit and integration tests for shared grounding, cross-file context, FP gate, and diffs."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from app.services.audit_engine.blackboard import (
    AuditBlackboard,
    CandidateFinding,
    EvidenceStep,
    HardGateValidator,
)
from app.services.audit_engine.grounding import (
    CallerRef,
    CrossFileContext,
    DefenseRef,
    RepoSymbolIndex,
    anchor_finding_in_memory,
    anchor_finding_to_disk,
    build_cross_file_context,
    build_cross_file_context_in_memory,
    ensure_remediation_and_diff,
    evaluate_balanced_fp_gate,
    expand_diff_with_callers,
)
from app.services.audit_engine.tools.submissions import (
    CriticReview,
    CriticSubmission,
    FindingInput,
    SubmitArtifactTool,
)


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _sample_python_file() -> str:
    return "\n".join(
        [
            "import sqlite3",
            "",
            "def connect_db():",
            "    return sqlite3.connect('app.db')",
            "",
            "def helper_padding_one():",
            "    return 1",
            "",
            "def run_user_query(user_input):",
            "    conn = connect_db()",
            "    sql = f'SELECT * FROM users WHERE name = {user_input}'",
            "    return conn.execute(sql)",
            "",
            "def trailing_one():",
            "    return 'a'",
            "",
            "def trailing_two():",
            "    return 'b'",
            "",
            "def trailing_three():",
            "    return 'c'",
            "",
        ]
    )


class TestAnchorFindingToDisk:
    def test_exact_match_populates_plus_minus_5_context(self, tmp_path: Path):
        _write(tmp_path, "app/db.py", _sample_python_file())
        result = anchor_finding_to_disk(
            tmp_path,
            "app/db.py",
            11,
            12,
            code_snippet=(
                "    sql = f'SELECT * FROM users WHERE name = {user_input}'\n"
                "    return conn.execute(sql)"
            ),
        )
        assert result.grounding_status == "grounded"
        assert (result.line_start, result.line_end) == (11, 12)
        assert "SELECT * FROM users" in (result.code_snippet or "")
        assert result.code_context is not None

        ctx = json.loads(result.code_context)
        assert set(ctx) == {"start_line", "end_line", "highlight_start", "highlight_end", "lines"}
        assert ctx["start_line"] == 6
        assert ctx["end_line"] == 17
        assert ctx["highlight_start"] == 11
        assert ctx["highlight_end"] == 12
        assert len(ctx["lines"]) == 12
        highlighted = [entry["line"] for entry in ctx["lines"] if entry["highlighted"]]
        assert highlighted == [11, 12]
        assert ctx["lines"][5]["text"].strip().startswith("sql = f'SELECT")

    def test_drifted_line_is_reanchored(self, tmp_path: Path):
        _write(tmp_path, "app/db.py", _sample_python_file())
        result = anchor_finding_to_disk(
            tmp_path,
            "app/db.py",
            3,  # Drifted from actual line 11.
            4,
            code_snippet="sql = f'SELECT * FROM users WHERE name = {user_input}'",
        )
        assert result.grounding_status == "reanchored"
        assert (result.line_start, result.line_end) == (11, 11)
        assert result.anchor_note is not None
        assert result.anchor_note.startswith("reanchored_from_3_4_to_11_11")
        ctx = json.loads(result.code_context or "{}")
        assert ctx["highlight_start"] == 11

    def test_whitespace_normalized_drift_recovery(self, tmp_path: Path):
        _write(tmp_path, "app/db.py", _sample_python_file())
        result = anchor_finding_to_disk(
            tmp_path,
            "app/db.py",
            1,
            1,
            code_snippet="sql   =   f'SELECT * FROM users WHERE name = {user_input}'",
        )
        assert result.grounding_status == "reanchored"
        assert (result.line_start, result.line_end) == (11, 11)

    def test_symbol_fallback_reanchors_when_snippet_differs(self, tmp_path: Path):
        _write(tmp_path, "app/db.py", _sample_python_file())
        result = anchor_finding_to_disk(
            tmp_path,
            "app/db.py",
            1,
            1,
            code_snippet="totally_invented_line(999)",
            symbol_name="run_user_query",
        )
        assert result.grounding_status == "reanchored"
        assert (result.line_start, result.line_end) == (9, 9)
        assert result.anchor_note == "reanchored_by_symbol:run_user_query"
        assert "def run_user_query" in (result.code_snippet or "")

    def test_fabricated_snippet_is_ungrounded(self, tmp_path: Path):
        _write(tmp_path, "app/db.py", _sample_python_file())
        result = anchor_finding_to_disk(
            tmp_path,
            "app/db.py",
            5,
            5,
            code_snippet="os.system(nonexistent_fabricated_variable)",
        )
        assert result.grounding_status == "ungrounded"
        assert result.code_context is None
        assert result.anchor_note == "snippet_not_found"

    def test_path_traversal_and_escaping_symlink_rejected(self, tmp_path: Path):
        repo = tmp_path / "repo"
        repo.mkdir()
        outside = tmp_path / "secret.py"
        outside.write_text("SECRET = 'top-secret'\n", encoding="utf-8")
        _write(repo, "ok.py", "x = 1\n")
        link = repo / "escape.py"
        link.symlink_to(outside)

        traversal = anchor_finding_to_disk(repo, "../secret.py", 1, 1, code_snippet="SECRET")
        assert traversal.grounding_status == "ungrounded"
        assert traversal.anchor_note == "path_outside_root"
        assert traversal.code_context is None

        symlink_res = anchor_finding_to_disk(repo, "escape.py", 1, 1, code_snippet="SECRET")
        assert symlink_res.grounding_status == "ungrounded"
        assert symlink_res.anchor_note == "path_outside_root"
        assert symlink_res.code_context is None


class TestAnchorFindingInMemory:
    def test_exact_drifted_and_hallucinated_snippets(self):
        src = _sample_python_file()

        exact = anchor_finding_in_memory(
            "app/db.py",
            src,
            11,
            12,
            code_snippet=(
                "    sql = f'SELECT * FROM users WHERE name = {user_input}'\n"
                "    return conn.execute(sql)"
            ),
        )
        assert exact.grounding_status == "grounded"
        assert (exact.line_start, exact.line_end) == (11, 12)
        exact_ctx = json.loads(exact.code_context or "{}")
        assert exact_ctx["start_line"] == 6
        assert exact_ctx["end_line"] == 17
        assert exact_ctx["highlight_start"] == 11

        drifted = anchor_finding_in_memory(
            "app/db.py",
            src,
            3,
            4,
            code_snippet="sql = f'SELECT * FROM users WHERE name = {user_input}'",
        )
        assert drifted.grounding_status == "reanchored"
        assert (drifted.line_start, drifted.line_end) == (11, 11)
        assert drifted.anchor_note == "reanchored_from_3_4_to_11_11"
        drifted_ctx = json.loads(drifted.code_context or "{}")
        assert (drifted_ctx["start_line"], drifted_ctx["end_line"]) == (6, 16)
        assert (drifted_ctx["highlight_start"], drifted_ctx["highlight_end"]) == (11, 11)

        hallucinated = anchor_finding_in_memory(
            "app/db.py",
            src,
            5,
            5,
            code_snippet="os.system(nonexistent_fabricated_variable)",
        )
        assert hallucinated.grounding_status == "ungrounded"
        assert hallucinated.code_context is None
        assert hallucinated.anchor_note == "snippet_not_found"

        empty = anchor_finding_in_memory("app/empty.py", "", 1, 1, code_snippet="x = 1")
        assert empty.grounding_status == "ungrounded"
        assert empty.anchor_note == "empty_file"


class TestCrossFileContextAndDiffExpansion:
    def test_route_entrypoint_defense_and_test_classification(self, tmp_path: Path):
        _write(
            tmp_path,
            "app/security.py",
            "def require_auth(user):\n    return get_current_user(user)\n",
        )
        _write(
            tmp_path,
            "app/service.py",
            "from app.security import require_auth\n"
            "\n"
            "def execute_report_query(name):\n"
            "    return f'SELECT {name}'\n",
        )
        _write(
            tmp_path,
            "app/routes.py",
            "from fastapi import APIRouter\n"
            "from app.service import execute_report_query\n"
            "router = APIRouter()\n"
            "\n"
            "@router.get('/reports')\n"
            "def report_endpoint(name: str):\n"
            "    return execute_report_query(name)\n",
        )
        _write(
            tmp_path,
            "tests/test_service.py",
            "from app.service import execute_report_query\n"
            "def test_query():\n"
            "    assert execute_report_query('ok')\n",
        )
        _write(tmp_path, "app/unrelated.py", "def unrelated_fn():\n    return 42\n")

        index = RepoSymbolIndex(tmp_path).build()
        service_text = (tmp_path / "app/service.py").read_text(encoding="utf-8")
        ctx = build_cross_file_context(tmp_path, "app/service.py", service_text, index=index)

        assert ctx.is_test_or_dead_file is False
        assert ctx.has_external_entrypoint_caller is True
        assert "execute_report_query" in ctx.defined_symbols
        assert any(c.file_path == "app/routes.py" and c.is_entrypoint for c in ctx.callers)
        assert any(c.file_path == "tests/test_service.py" and c.is_test for c in ctx.callers)
        assert any(d.file_path == "app/security.py" and d.kind == "auth" for d in ctx.defenses)

        prompt_block = ctx.to_prompt_block()
        assert "External entrypoint caller found: yes" in prompt_block
        assert "app/routes.py" in prompt_block
        assert "app/security.py" in prompt_block

        test_ctx = build_cross_file_context(
            tmp_path,
            "tests/test_service.py",
            (tmp_path / "tests/test_service.py").read_text(encoding="utf-8"),
            index=index,
        )
        assert test_ctx.is_test_or_dead_file is True

        expanded = expand_diff_with_callers(tmp_path, ["app/service.py"])
        assert expanded[0] == "app/service.py"
        assert "app/routes.py" in expanded
        assert "app/security.py" in expanded
        assert "app/unrelated.py" not in expanded

    def test_from_file_map_and_incremental_add_file_without_duplicate_defenses(self):
        security_src = "def require_auth(user):\n    return get_current_user(user)\n"
        service_src = (
            "from app.security import require_auth\n"
            "\n"
            "def execute_report_query(name):\n"
            "    return f'SELECT {name}'\n"
        )
        routes_src = (
            "from fastapi import APIRouter\n"
            "from app.service import execute_report_query\n"
            "router = APIRouter()\n"
            "\n"
            "@router.get('/reports')\n"
            "def report_endpoint(name: str):\n"
            "    return execute_report_query(name)\n"
        )

        # Full in-memory map (SSH / Gitblit shape).
        map_index = RepoSymbolIndex.from_file_map(
            {
                "app/security.py": security_src,
                "app/service.py": service_src,
                "app/routes.py": routes_src,
            }
        )
        map_ctx = build_cross_file_context_in_memory("app/service.py", service_src, index=map_index)
        assert map_ctx.has_external_entrypoint_caller is True
        assert any(c.file_path == "app/routes.py" and c.is_entrypoint for c in map_ctx.callers)
        assert any(d.file_path == "app/security.py" and d.kind == "auth" for d in map_ctx.defenses)

        # Incremental API-fetched shape: add callee first, then caller, then security module.
        inc_index = RepoSymbolIndex.from_file_map({})
        inc_index.add_file("app/service.py", service_src)
        inc_index.add_file("app/routes.py", routes_src)
        inc_index.add_file("app/security.py", security_src)
        defense_count_before = len(inc_index.defenses)
        stem_count_before = len(inc_index._by_stem["security"])
        sym_count_before = len(inc_index.symbol_to_files["require_auth"])
        ref_count_before = len(inc_index.token_refs["execute_report_query"])

        # Re-adding an already indexed file (with unnormalized prefix) must be a no-op.
        inc_index.add_file("./app/security.py", security_src)
        inc_index.add_file("/workspace/app/routes.py", routes_src)
        assert len(inc_index.defenses) == defense_count_before
        assert len(inc_index._by_stem["security"]) == stem_count_before
        assert len(inc_index.symbol_to_files["require_auth"]) == sym_count_before
        assert len(inc_index.token_refs["execute_report_query"]) == ref_count_before

        inc_ctx = build_cross_file_context_in_memory("app/service.py", service_src, index=inc_index)
        assert inc_ctx.has_external_entrypoint_caller is True
        assert any(c.file_path == "app/routes.py" and c.is_entrypoint for c in inc_ctx.callers)
        assert any(d.file_path == "app/security.py" and d.kind == "auth" for d in inc_ctx.defenses)

        # Reverse order: caller added before callee still resolves cross-file caller.
        rev_index = RepoSymbolIndex.from_file_map({})
        rev_index.add_file("app/routes.py", routes_src)
        rev_index.add_file("app/service.py", service_src)
        rev_ctx = build_cross_file_context_in_memory("app/service.py", service_src, index=rev_index)
        assert rev_ctx.has_external_entrypoint_caller is True
        assert any(c.file_path == "app/routes.py" and c.is_entrypoint for c in rev_ctx.callers)


class TestBalancedFPGate:
    def test_rejected_fp_for_test_file_and_guarded_unreachable(self):
        test_ctx = CrossFileContext(file_path="tests/test_auth.py", is_test_or_dead_file=True)
        d_test = evaluate_balanced_fp_gate(
            file_path="tests/test_auth.py",
            severity="high",
            cross_file_ctx=test_ctx,
        )
        assert d_test.verdict == "rejected_fp"
        assert d_test.status == "false_positive"
        assert any("tests/test_auth.py:" in item for item in d_test.counter_evidence)

        guarded_ctx = CrossFileContext(
            file_path="app/handler.py",
            defenses=[DefenseRef("app/auth.py", 12, "auth", "@login_required")],
        )
        d_guarded = evaluate_balanced_fp_gate(
            file_path="app/handler.py",
            severity="critical",
            reachability="unreachable_or_guarded",
            cross_file_ctx=guarded_ctx,
        )
        assert d_guarded.verdict == "rejected_fp"
        assert d_guarded.status == "false_positive"
        assert any("app/auth.py:12" in item for item in d_guarded.counter_evidence)

        d_critic = evaluate_balanced_fp_gate(
            file_path="app/handler.py",
            severity="high",
            critic_verdict="rejected_fp",
            counter_evidence=["app/middleware.py:7 validates input schema"],
        )
        assert d_critic.verdict == "rejected_fp"
        assert d_critic.counter_evidence == ["app/middleware.py:7 validates input schema"]

    def test_needs_review_and_severity_cap(self):
        d_internal = evaluate_balanced_fp_gate(
            file_path="app/service.py",
            severity="high",
            reachability="internal_unproven",
        )
        assert d_internal.verdict == "needs_review"
        assert d_internal.status == "needs_review"
        assert d_internal.severity == "medium"

        d_ungrounded = evaluate_balanced_fp_gate(
            file_path="app/service.py",
            severity="critical",
            reachability="external_proven",
            grounding_status="ungrounded",
        )
        assert d_ungrounded.verdict == "needs_review"
        assert d_ungrounded.severity == "medium"

        d_unproven = evaluate_balanced_fp_gate(
            file_path="app/service.py",
            severity="high",
            reachability=None,
            caller_checked=False,
        )
        assert d_unproven.verdict == "needs_review"
        assert d_unproven.severity == "medium"

    def test_accepted_external_proven_and_non_security_passthrough(self):
        d_ext = evaluate_balanced_fp_gate(
            file_path="app/routes.py",
            severity="critical",
            reachability="external_proven",
            grounding_status="grounded",
            cross_file_ctx=CrossFileContext(
                file_path="app/routes.py",
                callers=[CallerRef("app/routes.py", 1, "@app.get('/')", True, False)],
                has_external_entrypoint_caller=True,
            ),
        )
        assert d_ext.verdict == "accepted"
        assert d_ext.status == "open"
        assert d_ext.severity == "critical"

        d_style = evaluate_balanced_fp_gate(
            file_path="app/util.py",
            severity="high",
            reachability=None,
            issue_type="style",
        )
        assert d_style.verdict == "accepted"
        assert d_style.severity == "high"


class TestEnsureRemediationAndDiff:
    def test_preformatted_diff_passthrough(self):
        patch = "--- a/app.py\n+++ b/app.py\n@@ -10,1 +10,1 @@\n-eval(x)\n+ast.literal_eval(x)"
        remediation, diff = ensure_remediation_and_diff(
            "app.py", 10, 10, "eval(x)", "Avoid eval", patch, vulnerability_type="rce"
        )
        assert remediation == "Avoid eval"
        assert diff == patch

    def test_bare_hunk_gets_unified_headers(self):
        remediation, diff = ensure_remediation_and_diff(
            "src/app.py",
            12,
            12,
            "eval(x)",
            None,
            "@@ -12,1 +12,1 @@\n-eval(x)\n+safe_eval(x)",
            vulnerability_type="rce",
        )
        assert remediation
        assert diff.startswith("--- a/src/app.py\n+++ b/src/app.py\n@@ -12,1 +12,1 @@")

    def test_raw_replacement_shifted_to_line_start(self):
        remediation, diff = ensure_remediation_and_diff(
            "src/db.py",
            25,
            25,
            "cur.execute(f'SELECT {x}')",
            "Parameterize SQL",
            "cur.execute('SELECT ?', (x,))",
            vulnerability_type="sql injection",
        )
        assert remediation == "Parameterize SQL"
        assert "--- a/src/db.py" in diff
        assert "+++ b/src/db.py" in diff
        assert "@@ -25,1 +25,1 @@" in diff
        assert "-cur.execute(f'SELECT {x}')" in diff
        assert "+cur.execute('SELECT ?', (x,))" in diff

    def test_missing_or_identical_fix_code_produces_fallback_diff(self):
        remediation, diff = ensure_remediation_and_diff(
            "src/db.py",
            8,
            8,
            "cur.execute(sql)",
            None,
            None,
            vulnerability_type="sql",
        )
        assert "parameterized" in remediation.lower()
        assert diff.startswith("--- a/src/db.py\n+++ b/src/db.py\n@@ -8,1 +8,2 @@")
        assert "TODO:" in diff

        _, identical_diff = ensure_remediation_and_diff(
            "src/db.py",
            8,
            8,
            "cur.execute(sql)",
            "Use bind parameters",
            "cur.execute(sql)",
            vulnerability_type="sql",
        )
        assert identical_diff.startswith("--- a/src/db.py\n+++ b/src/db.py\n")
        assert "TODO:" in identical_diff


class TestHardGateAndSubmissionSchemas:
    def test_hard_gate_ground_and_validate_reanchors_and_sets_context(self, tmp_path: Path):
        _write(tmp_path, "app/calc.py", _sample_python_file())
        finding = CandidateFinding(
            finding_id="f-1",
            author_agent_id="hunter-1",
            title="SQL injection",
            vulnerability_type="sql_injection",
            severity="high",
            file_path="app/calc.py",
            line_start=3,  # Drifted from line 11.
            line_end=3,
            symbol_name="run_user_query",
            summary="Unsanitized SQL query",
            evidence_chain=[
                EvidenceStep(
                    step=1,
                    file_path="app/calc.py",
                    line_start=11,
                    line_end=11,
                    symbol="run_user_query",
                    role="sink",
                    code_snippet="sql = f'SELECT * FROM users WHERE name = {user_input}'",
                    explanation="String interpolation into SQL.",
                )
            ],
        )
        validator = HardGateValidator(tmp_path)
        passed, errors, repairs = validator.ground_and_validate(finding, context_lines=5)
        assert passed is True, errors
        assert repairs[1]
        assert (finding.line_start, finding.line_end) == (11, 11)
        assert finding.grounding_status == "reanchored"
        ctx = json.loads(finding.code_context or "{}")
        assert ctx["highlight_start"] == 11
        assert ctx["start_line"] == 6 and ctx["end_line"] == 16

    async def test_finding_input_and_critic_review_new_fields(self, tmp_path: Path):
        _write(tmp_path, "app.py", "def handle(x):\n    return eval(x)\n")
        fi = FindingInput(
            finding_id="f-schema",
            title="Code injection",
            vulnerability_type="rce",
            severity="high",
            file_path="app.py",
            line_start=2,
            line_end=2,
            summary="Uses eval on untrusted input.",
            reachability="external_proven",
            remediation_guide="Use ast.literal_eval",
            fix_diff="--- a/app.py\n+++ b/app.py\n@@ -2,1 +2,1 @@\n-    return eval(x)\n+    return x",
            evidence_chain=[
                EvidenceStep(
                    step=1,
                    file_path="app.py",
                    line_start=2,
                    line_end=2,
                    symbol="handle",
                    role="sink",
                    code_snippet="return eval(x)",
                    explanation="Calls eval.",
                )
            ],
        )
        assert fi.reachability == "external_proven"
        assert fi.remediation_guide == "Use ast.literal_eval"
        with pytest.raises(ValidationError):
            FindingInput.model_validate({**fi.model_dump(), "unexpected_field": 123})

        board = AuditBlackboard("task-1", tmp_path / "board")
        candidate = CandidateFinding(
            **fi.model_dump(
                include={
                    "finding_id",
                    "title",
                    "vulnerability_type",
                    "severity",
                    "file_path",
                    "line_start",
                    "line_end",
                    "summary",
                    "reachability",
                    "remediation_guide",
                    "fix_diff",
                    "evidence_chain",
                }
            ),
            author_agent_id="hunter-1",
            caller_checked=True,
        )
        await board.add_finding(candidate)

        critic_ctx = SimpleNamespace(
            agent_id="critic-1",
            role="critic",
            blackboard=board,
            hard_gate=HardGateValidator(tmp_path),
            includes_file=lambda _p: True,
        )
        tool = SubmitArtifactTool(critic_ctx)
        # Leave caller_checked unset so model_fields_set preserves hunter/prior True value.
        res = await tool.execute(
            CriticSubmission.model_validate(
                {
                    "artifact_type": "critic_review",
                    "payload": {
                        "finding_id": "f-schema",
                        "verdict": "accepted",
                        "confidence": 0.9,
                        "reasoning": "Reachable sink confirmed.",
                        "defense_checked": True,
                        "reachability": "external_proven",
                        "remediation_guide": "Refined guidance",
                        "fix_diff": "--- a/app.py\n+++ b/app.py\n@@ -2,1 +2,1 @@\n-eval(x)\n+safe(x)",
                    },
                }
            )
        )
        assert res.is_error is False, res
        stored = await board.get_finding("f-schema")
        assert stored is not None
        assert stored.caller_checked is True
        assert stored.defense_checked is True
        assert stored.reachability == "external_proven"
        assert stored.remediation_guide == "Refined guidance"
        assert stored.fix_diff and "safe(x)" in stored.fix_diff

        review = CriticReview(
            finding_id="f-schema",
            verdict="downgraded",
            confidence=0.7,
            reasoning="Internal only",
            caller_checked=True,
            defense_checked=False,
            reachability="internal_unproven",
        )
        assert review.caller_checked is True
        assert review.reachability == "internal_unproven"
