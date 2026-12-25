"""Wave 13A-2 unit tests for FP root-cause gates, tier_b framework_caveat, and prompt contracts."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

from app.services.audit_engine.agents import prompts
from app.services.audit_engine.agents.assignments import assignment_tools
from app.services.audit_engine.blackboard import (
    AuditBlackboard,
    CandidateFinding,
    EvidenceStep,
    HardGateValidator,
)
from app.services.audit_engine.grounding import (
    RepoSymbolIndex,
    build_cross_file_context_in_memory,
    evaluate_balanced_fp_gate,
    is_hygiene_config_cwe,
)
from app.services.audit_engine.intelligence import CodeIndex, CodeIntelligenceService, LSPBridge
from app.services.audit_engine.runtime import ContextManager
from app.services.audit_engine.sandbox import ExecResult, SandboxProtocol, SandboxSpec
from app.services.audit_engine.tools import AuditToolContext
from app.services.audit_engine.tools.submissions import (
    SubmitArtifactTool,
    VerifierSubmission,
)

SAMPLE_FIX_DIFF = (
    "--- a/app.py\n"
    "+++ b/app.py\n"
    "@@ -1,2 +1,2 @@\n"
    "-    return db.execute(f'SELECT * FROM t WHERE k = {x}')\n"
    "+    return db.execute('SELECT * FROM t WHERE k = ?', (x,))"
)


def _make_candidate(
    finding_id: str = "f-1",
    cwe_id: str = "CWE-89",
    vulnerability_type: str = "sql_injection",
) -> CandidateFinding:
    return CandidateFinding(
        finding_id=finding_id,
        author_agent_id="hunter-1",
        title="SQL Injection in query helper",
        vulnerability_type=vulnerability_type,
        cwe_id=cwe_id,
        severity="high",
        file_path="app.py",
        line_start=2,
        line_end=2,
        symbol_name="run_query",
        summary="Unsanitized input interpolated into SQL query.",
        evidence_chain=[
            EvidenceStep(
                step=1,
                file_path="app.py",
                line_start=1,
                line_end=1,
                symbol="run_query",
                role="source",
                code_snippet="def run_query(x):",
                explanation="Entry parameter.",
            ),
            EvidenceStep(
                step=2,
                file_path="app.py",
                line_start=2,
                line_end=2,
                symbol="run_query",
                role="sink",
                code_snippet="    return db.execute(f'SELECT * FROM t WHERE k = {x}')",
                explanation="SQL interpolation sink.",
            ),
        ],
    )


async def _make_verifier_submit_tool(
    tmp_path: Path, finding_id: str = "f-1"
) -> tuple[AuditBlackboard, SubmitArtifactTool]:
    (tmp_path / "app.py").write_text(
        "def run_query(x):\n    return db.execute(f'SELECT * FROM t WHERE k = {x}')\n",
        encoding="utf-8",
    )
    board = AuditBlackboard("task-v13-fp", tmp_path / "board")
    await board.add_finding(_make_candidate(finding_id))
    ctx = SimpleNamespace(
        agent_id="verifier-1",
        role="verifier",
        blackboard=board,
        hard_gate=HardGateValidator(tmp_path),
        project_root=tmp_path,
        includes_file=lambda _p: True,
    )
    return board, SubmitArtifactTool(ctx)


async def test_submit_artifact_sets_framework_caveat_on_tier_b_script_and_preserves_fields(
    tmp_path: Path,
) -> None:
    board, tool = await _make_verifier_submit_tool(tmp_path)

    # 1. Omitted verification_artifact still creates framework_caveat metadata on tier_b_script.
    res = await tool.execute(
        VerifierSubmission.model_validate(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-1",
                    "verification_tier": "tier_b_script",
                    "verification_status": "confirmed",
                    "poc_script": "go test ./...",
                    "poc_output": "PASS mock sql.DB driver",
                    "remediation_guide": "Parameterize SQL query.",
                    "fix_diff": SAMPLE_FIX_DIFF,
                },
            }
        )
    )
    assert res.is_error is False
    stored = await board.get_finding("f-1")
    assert stored is not None
    assert stored.verification_artifact is not None
    assert stored.verification_artifact["framework_caveat"] is True
    assert (
        "bypassed full-stack framework middleware"
        in (stored.verification_artifact["framework_caveat_reason"])
    )
    assert res.artifact["verification_artifact"] == stored.verification_artifact

    # 2. Existing artifact fields and custom reason are preserved; framework_caveat=False is overridden.
    caller_artifact = {
        "kind": "sandbox_executed",
        "not_executed": False,
        "sandbox_provenance": {"exit_code": 0},
        "framework_caveat": False,
        "framework_caveat_reason": "Mock database/sql driver bypassed HTTP auth middleware.",
    }
    res2 = await tool.execute(
        VerifierSubmission.model_validate(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-1",
                    "verification_tier": "tier_b_script",
                    "verification_status": "confirmed",
                    "poc_output": "PASS mock driver",
                    "verification_artifact": caller_artifact,
                },
            }
        )
    )
    assert res2.is_error is False
    assert caller_artifact["framework_caveat"] is False
    stored2 = await board.get_finding("f-1")
    assert stored2 is not None and stored2.verification_artifact is not None
    assert stored2.verification_artifact["kind"] == "sandbox_executed"
    assert stored2.verification_artifact["not_executed"] is False
    assert stored2.verification_artifact["sandbox_provenance"] == {"exit_code": 0}
    assert stored2.verification_artifact["framework_caveat"] is True
    assert (
        stored2.verification_artifact["framework_caveat_reason"]
        == "Mock database/sql driver bypassed HTTP auth middleware."
    )


async def test_submit_artifact_tier_a_poc_omits_and_clears_stale_framework_caveat(
    tmp_path: Path,
) -> None:
    board, tool = await _make_verifier_submit_tool(tmp_path)

    # First record tier_b_script -> sets framework_caveat=True.
    res_b = await tool.execute(
        VerifierSubmission.model_validate(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-1",
                    "verification_tier": "tier_b_script",
                    "verification_status": "confirmed",
                    "poc_output": "isolated pass",
                },
            }
        )
    )
    assert res_b.is_error is False
    stored_b = await board.get_finding("f-1")
    assert stored_b is not None and stored_b.verification_artifact is not None
    assert stored_b.verification_artifact["framework_caveat"] is True

    # Switching tier_b_script -> tier_a_poc without verification_artifact clears stale caveat.
    res_a = await tool.execute(
        VerifierSubmission.model_validate(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-1",
                    "verification_tier": "tier_a_poc",
                    "verification_status": "confirmed",
                    "poc_output": "live exploit confirmed",
                    "reproduction_steps": ["Send crafted request to 127.0.0.1:8080"],
                },
            }
        )
    )
    assert res_a.is_error is False
    stored_a = await board.get_finding("f-1")
    assert stored_a is not None
    assert stored_a.verification_tier == "tier_a_poc"
    assert stored_a.verification_artifact is None

    # Switching tier_b_script -> tier_a_poc with a cloned artifact carrying stale caveat strips it.
    await tool.execute(
        VerifierSubmission.model_validate(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-1",
                    "verification_tier": "tier_b_script",
                    "verification_status": "confirmed",
                    "poc_output": "isolated pass",
                },
            }
        )
    )
    res_a_cloned = await tool.execute(
        VerifierSubmission.model_validate(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-1",
                    "verification_tier": "tier_a_poc",
                    "verification_status": "confirmed",
                    "poc_output": "live exploit confirmed",
                    "verification_artifact": {
                        "kind": "sandbox_executed",
                        "not_executed": False,
                        "framework_caveat": True,
                        "framework_caveat_reason": "stale tier_b caveat",
                    },
                },
            }
        )
    )
    assert res_a_cloned.is_error is False
    stored_a2 = await board.get_finding("f-1")
    assert stored_a2 is not None and stored_a2.verification_artifact is not None
    assert stored_a2.verification_artifact == {
        "kind": "sandbox_executed",
        "not_executed": False,
    }
    assert "framework_caveat" not in res_a_cloned.artifact["verification_artifact"]

    # Switching tier_b_script -> tier_c_static also clears stale caveat and poc_output.
    await tool.execute(
        VerifierSubmission.model_validate(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-1",
                    "verification_tier": "tier_b_script",
                    "verification_status": "confirmed",
                    "poc_output": "isolated pass",
                },
            }
        )
    )
    res_c = await tool.execute(
        VerifierSubmission.model_validate(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-1",
                    "verification_tier": "tier_c_static",
                    "verification_status": "confirmed",
                    "reproduction_steps": ["Static review of sink"],
                },
            }
        )
    )
    assert res_c.is_error is False
    stored_c = await board.get_finding("f-1")
    assert stored_c is not None
    assert stored_c.verification_tier == "tier_c_static"
    assert stored_c.poc_output is None
    assert stored_c.verification_artifact is None


async def test_assigned_verifier_submission_marks_tier_b_caveat_and_not_tier_a(
    tmp_path: Path,
) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text(
        "def run_query(x):\n    return db.execute(f'SELECT * FROM t WHERE k = {x}')\n",
        encoding="utf-8",
    )
    (repo_dir / "tests").mkdir()
    (repo_dir / "tests" / "test_app.py").write_text("def test_ok():\n    assert True\n")

    sandbox = AsyncMock(spec=SandboxProtocol)
    sandbox.spec = SandboxSpec(task_id="task-v13-assigned", image="deepaudit/sandbox-base:latest")
    sandbox.image = "deepaudit/sandbox-base:latest"
    sandbox.image_digest = "sha256:abc123"
    sandbox.network_mode = "none"
    sandbox.exec = AsyncMock(
        side_effect=[
            ExecResult(
                exit_code=0,
                stdout="1 passed in 0.02s\n",
                stderr="",
                duration_ms=20,
                timed_out=False,
                truncated=False,
            ),
            ExecResult(
                exit_code=0,
                stdout='{"status": 200, "headers": {"content-type": "application/json"}, "body": "{\\"leaked\\": true}"}\n',
                stderr="",
                duration_ms=10,
                timed_out=False,
                truncated=False,
            ),
        ]
    )

    board = AuditBlackboard("task-v13-assigned", tmp_path / "board")
    await board.add_finding(_make_candidate("f-b", vulnerability_type="sql_injection"))
    await board.add_finding(_make_candidate("f-a", vulnerability_type="sql_injection_http"))
    with CodeIndex(repo_dir) as code_index:
        code_index.build()
        intelligence = CodeIntelligenceService(
            code_index, sandbox, lsp=LSPBridge(sandbox, primary_languages=[])
        )
        ctx = AuditToolContext(
            task_id="task-v13-assigned",
            agent_id="verifier-assigned",
            role="verifier",
            project_root=repo_dir,
            intelligence=intelligence,
            blackboard=board,
            hard_gate=HardGateValidator(repo_dir),
            sandbox=sandbox,
        )

        tools_b = {
            t.name: t
            for t in assignment_tools(
                ctx,
                None,
                ["f-b"],
                allow_sandbox=True,
                context=ContextManager(prompts.VERIFIER_SYSTEM_PROMPT, "{}"),
            )
        }
        assert not (await tools_b["sandbox_exec"].run({"test_path": "tests/test_app.py"})).is_error
        sub_b = await tools_b["submit_artifact"].run(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-b",
                    "verification_tier": "tier_b_script",
                    "verification_status": "confirmed",
                    "remediation_guide": "Parameterize SQL query.",
                    "fix_diff": SAMPLE_FIX_DIFF,
                },
            }
        )
        assert not sub_b.is_error
        stored_b = await board.get_finding("f-b")
        assert stored_b is not None and stored_b.verification_artifact is not None
        assert stored_b.verification_artifact["kind"] == "sandbox_executed"
        assert stored_b.verification_artifact["not_executed"] is False
        assert stored_b.verification_artifact["framework_caveat"] is True
        assert stored_b.verification_artifact["framework_caveat_reason"]

        tools_a = {
            t.name: t
            for t in assignment_tools(
                ctx,
                None,
                ["f-a"],
                allow_sandbox=True,
                context=ContextManager(prompts.VERIFIER_SYSTEM_PROMPT, "{}"),
            )
        }
        assert not (
            await tools_a["sandbox_http"].run({"method": "GET", "path": "/query?x=1", "port": 8080})
        ).is_error
        sub_a = await tools_a["submit_artifact"].run(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-a",
                    "verification_tier": "tier_a_poc",
                    "verification_status": "confirmed",
                    "reproduction_steps": ["GET /query?x=1 against live loopback service"],
                    "remediation_guide": "Parameterize SQL query.",
                    "fix_diff": SAMPLE_FIX_DIFF,
                },
            }
        )
        assert not sub_a.is_error
        stored_a = await board.get_finding("f-a")
        assert stored_a is not None and stored_a.verification_artifact is not None
        assert stored_a.verification_artifact["kind"] == "sandbox_executed"
        assert stored_a.verification_artifact["not_executed"] is False
        assert "framework_caveat" not in stored_a.verification_artifact


def test_prompt_contracts_encode_v13_fp_root_cause_rules() -> None:
    critic = prompts.CRITIC_SYSTEM_PROMPT
    skeptic = prompts.CRITIC_SKEPTIC_ADDENDUM
    verifier = prompts.VERIFIER_SYSTEM_PROMPT

    # Critic & Skeptic: catch-all filter chains, exact config values, allowlists, hygiene distinction.
    for text in (critic, skeptic):
        lower = text.lower()
        assert "/**" in text
        assert "filterchaindefinitionmap" in lower
        assert "unauthenticated" in lower
        assert "verbatim" in lower
        assert "application*.yml" in text
        assert "scheduleutils.whitelist" in lower
        assert "cwe-319" in lower and "cwe-400" in lower and "cwe-614" in lower

    assert "<UNTRUSTED_CODE_*>" in critic
    assert "[!SUSPECTED_PROMPT_INJECTION]" in critic
    assert "never comments alone" in critic.lower()

    # Verifier: ban tier_a_poc on hygiene/config observations, tier_b framework_caveat, blind repro steps.
    v_lower = verifier.lower()
    assert "never assign tier_a_poc" in v_lower
    assert "cwe-319" in v_lower and "cwe-400" in v_lower and "cwe-614" in v_lower
    assert "tier_c_static" in verifier
    assert "framework_caveat=true" in v_lower
    assert "bypasses full-stack framework middleware" in v_lower
    assert "captcha" in v_lower and "csrf" in v_lower and "captchaenabled=true" in v_lower
    assert "content-type" in v_lower
    assert "not bare http 200" in v_lower
    assert "<UNTRUSTED_CODE_*>" in verifier
    assert "[!SUSPECTED_PROMPT_INJECTION]" in verifier


def test_is_hygiene_config_cwe_and_balanced_fp_gate() -> None:
    for cwe in ("CWE-319", "cwe-400", "CWE-0614", "693", "CWE-1004: Missing HttpOnly"):
        assert is_hygiene_config_cwe(cwe) is True
    for cwe in ("CWE-89", "CWE-78", "CWE-94", "CWE-502", "CWE-22", "sql_injection", "", None):
        assert is_hygiene_config_cwe(cwe) is False

    # Unaccepted high-severity hygiene CWE is flagged for review and capped to medium.
    dec_en = evaluate_balanced_fp_gate(
        file_path="cmd/server/main.go",
        severity="high",
        reachability="external_proven",
        cwe_id="CWE-319",
    )
    assert dec_en.verdict == "needs_review"
    assert dec_en.severity == "medium"
    assert any("CWE-319" in note for note in dec_en.notes)

    dec_zh = evaluate_balanced_fp_gate(
        file_path="cmd/server/main.go",
        severity="high",
        reachability="external_proven",
        cwe_id="CWE-400",
        output_language="zh-CN",
    )
    assert dec_zh.verdict == "needs_review"
    assert dec_zh.severity == "medium"
    assert any("CWE-400" in note and "配置/安全基线" in note for note in dec_zh.notes)

    # Low/medium calibrated hygiene findings remain accepted without false rejection.
    dec_low = evaluate_balanced_fp_gate(
        file_path="ruoyi-common/CookieUtils.java",
        severity="low",
        reachability="external_proven",
        cwe_id="CWE-614",
    )
    assert dec_low.verdict == "accepted"
    assert dec_low.severity == "low"

    # Critic-accepted high CWE-400 (e.g., confirmed live DoS outage) is not overridden.
    dec_accepted = evaluate_balanced_fp_gate(
        file_path="pkg/parser/regex.go",
        severity="high",
        reachability="external_proven",
        cwe_id="CWE-400",
        critic_verdict="accepted",
    )
    assert dec_accepted.verdict == "accepted"
    assert dec_accepted.severity == "high"


def test_repo_symbol_index_detects_shiro_and_spring_security_filter_chains() -> None:
    files = {
        "src/main/java/com/ruoyi/framework/config/ShiroConfig.java": (
            "public class ShiroConfig {\n"
            "    public ShiroFilterFactoryBean shiroFilterFactoryBean() {\n"
            "        LinkedHashMap<String, String> filterChainDefinitionMap = new LinkedHashMap<>();\n"
            '        filterChainDefinitionMap.put("/**", "user");\n'
            "        return new ShiroFilterFactoryBean();\n"
            "    }\n"
            "}\n"
        ),
        "src/main/java/com/ruoyi/web/controller/SysJobController.java": (
            "public class SysJobController {\n"
            '    @RequiresPermissions("monitor:job:list")\n'
            "    public String list() { return null; }\n"
            "}\n"
        ),
    }
    index = RepoSymbolIndex.from_file_map(files)
    shiro_ctx = build_cross_file_context_in_memory(
        "src/main/java/com/ruoyi/framework/config/ShiroConfig.java",
        files["src/main/java/com/ruoyi/framework/config/ShiroConfig.java"],
        index=index,
    )
    assert any(
        d.kind == "auth" and "ShiroFilterFactoryBean" in d.snippet for d in shiro_ctx.defenses
    )

    ctrl_ctx = build_cross_file_context_in_memory(
        "src/main/java/com/ruoyi/web/controller/SysJobController.java",
        files["src/main/java/com/ruoyi/web/controller/SysJobController.java"],
        index=index,
    )
    assert any(d.kind == "auth" and "RequiresPermissions" in d.snippet for d in ctrl_ctx.defenses)
