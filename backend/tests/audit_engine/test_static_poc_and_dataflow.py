"""Tests for static verification request templates, artifact provenance, and dataflow_path persistence."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.v1.endpoints.agent_tasks import _serialize_finding
from app.db.base import Base
from app.models.agent_task import AgentFinding, AgentTask, CriticVerdict, VerificationTier
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine.agents import prompts
from app.services.audit_engine.agents.assignments import assignment_tools
from app.services.audit_engine.blackboard import (
    AuditBlackboard,
    CandidateFinding,
    EvidenceStep,
    HardGateValidator,
)
from app.services.audit_engine.intelligence import CodeIndex, CodeIntelligenceService, LSPBridge
from app.services.audit_engine.persistence import load_resume_state, sync_pipeline_state
from app.services.audit_engine.pipeline import (
    AgentTreeNodeRecord,
    AuditCoverage,
    AuditPipelineResult,
    AuditUsage,
)
from app.services.audit_engine.poc_template_synthesizer import (
    build_verification_artifact,
    classify_poc_format,
    extract_curl_and_http,
    synthesize_static_verification_template,
)
from app.services.audit_engine.runtime import ContextManager
from app.services.audit_engine.sandbox.manager import SandboxProtocol
from app.services.audit_engine.sandbox.models import ExecResult, SandboxProfile, SandboxSpec
from app.services.audit_engine.tools import AuditToolContext
from app.services.audit_engine.tools.submissions import SubmitArtifactTool

SAMPLE_FIX_DIFF = (
    "@@ -19 +19 @@\n"
    "-            f\"WHERE department = '{department}'\"\n"
    '+            "WHERE department = ?"\n'
)


def _make_spring_finding(finding_id: str = "cand-spring-1") -> CandidateFinding:
    return CandidateFinding(
        finding_id=finding_id,
        author_agent_id="hunter-1",
        title="Unsanitized SQL order parameter in job controller",
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        file_path="src/main/java/com/demo/SysJobController.java",
        line_start=68,
        line_end=75,
        symbol_name="addJob",
        summary="Parameter flows from HTTP controller to raw query concatenation.",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="source",
                file_path="src/main/java/com/demo/SysJobController.java",
                line_start=20,
                line_end=22,
                symbol="SysJobController",
                code_snippet='@RequestMapping("/monitor/job")\npublic class SysJobController {',
                explanation="Controller class route prefix.",
            ),
            EvidenceStep(
                step=2,
                role="source",
                file_path="src/main/java/com/demo/SysJobController.java",
                line_start=66,
                line_end=70,
                symbol="addJob",
                code_snippet='@PostMapping("/add")\npublic AjaxResult addJob(@RequestParam("invokeTarget") String invokeTarget) {',
                explanation="HTTP POST handler binds invokeTarget parameter.",
            ),
            EvidenceStep(
                step=3,
                role="sink",
                file_path="src/main/java/com/demo/SysJobMapper.java",
                line_start=131,
                line_end=133,
                symbol="insertJob",
                code_snippet='stmt.executeQuery("SELECT * FROM sys_job WHERE target = " + invokeTarget);',
                explanation="Unparameterized query execution.",
            ),
        ],
        hard_gate_passed=True,
        critic_verdict="accepted",
        critic_confidence=0.92,
    )


def _make_non_http_finding(finding_id: str = "cand-startup-1") -> CandidateFinding:
    return CandidateFinding(
        finding_id=finding_id,
        author_agent_id="hunter-2",
        title="Unsafe deserialization in startup initializer",
        vulnerability_type="deserialization",
        cwe_id="CWE-502",
        severity="high",
        file_path="src/main/java/com/demo/BootstrapLoader.java",
        line_start=44,
        line_end=48,
        symbol_name="initCache",
        summary="Startup hook deserializes cached state without type allowlist.",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="source",
                file_path="src/main/java/com/demo/BootstrapLoader.java",
                line_start=30,
                line_end=35,
                symbol="initCache",
                code_snippet="@PostConstruct\npublic void initCache() {\n  byte[] raw = cacheRepo.loadBootstrap();",
                explanation="Spring lifecycle startup hook reads persisted bytes.",
            ),
            EvidenceStep(
                step=2,
                role="sink",
                file_path="src/main/java/com/demo/BootstrapLoader.java",
                line_start=44,
                line_end=47,
                symbol="initCache",
                code_snippet="new ObjectInputStream(new ByteArrayInputStream(raw)).readObject();",
                explanation="Unrestricted ObjectInputStream.readObject call.",
            ),
        ],
        hard_gate_passed=True,
        critic_verdict="accepted",
    )


def _make_verifier_ctx(
    tmp_path: Path, sandbox: SandboxProtocol | None
) -> tuple[AuditToolContext, CodeIndex]:
    repo_root = tmp_path / "repo"
    repo_root.mkdir(parents=True, exist_ok=True)
    (repo_root / "app.py").write_text("def handler():\n    return 'ok'\n", encoding="utf-8")
    board = AuditBlackboard("task-static-poc", tmp_path / "board")
    index = CodeIndex(repo_root)
    index.build()
    intelligence = CodeIntelligenceService(
        index, sandbox, lsp=LSPBridge(sandbox, primary_languages=[])
    )
    ctx = AuditToolContext(
        task_id="task-static-poc",
        agent_id="verifier-1",
        role="verifier",
        project_root=repo_root,
        intelligence=intelligence,
        blackboard=board,
        hard_gate=HardGateValidator(repo_root),
        sandbox=sandbox,
    )
    return ctx, index


def _verifier_context(finding_ids: list[str]) -> ContextManager:
    return ContextManager(prompts.VERIFIER_SYSTEM_PROMPT, json.dumps({"finding_ids": finding_ids}))


def test_classify_and_extract_curl_and_http_variants():
    combined = (
        "# curl\n"
        "curl -i -sS -X POST 'http://<TARGET_HOST>/monitor/job/add' \\\n"
        "  -H 'Authorization: <AUTH_HEADER_OR_COOKIE>' \\\n"
        "  --data 'invokeTarget=<PARAM_VALUE>'\n\n"
        "# Burp Repeater (HTTP/1.1)\n"
        "POST /monitor/job/add HTTP/1.1\n"
        "Host: <TARGET_HOST>\n"
        "Authorization: <AUTH_HEADER_OR_COOKIE>\n"
        "Content-Type: application/x-www-form-urlencoded\n\n"
        "invokeTarget=<PARAM_VALUE>\n"
    )
    curl_cmd, http_raw = extract_curl_and_http(combined)
    assert curl_cmd is not None and curl_cmd.startswith("curl -i -sS -X POST")
    assert "invokeTarget=<PARAM_VALUE>" in curl_cmd
    assert http_raw is not None and http_raw.startswith("POST /monitor/job/add HTTP/1.1")
    assert http_raw.endswith("invokeTarget=<PARAM_VALUE>")
    assert classify_poc_format(combined) == "curl"

    http_only = "GET /api/items?id=<PARAM_VALUE> HTTP/1.1\nHost: <TARGET_HOST>\n"
    assert extract_curl_and_http(http_only) == (None, http_only.strip())
    assert classify_poc_format(http_only) == "http_raw"

    py_script = (
        "import urllib.request\nprint(urllib.request.urlopen('http://127.0.0.1:8000').status)\n"
    )
    assert extract_curl_and_http(py_script) == (None, None)
    assert classify_poc_format(py_script) == "script"

    assert extract_curl_and_http(None) == (None, None)
    assert classify_poc_format(None) == "steps"
    assert classify_poc_format("1. Review controller guard manually.") == "steps"


def test_synthesize_http_finding_emits_curl_and_burp_with_placeholders_bilingual():
    finding = _make_spring_finding()

    poc_en, steps_en, obs_en, art_en = synthesize_static_verification_template(
        finding, output_language="en-US"
    )
    assert poc_en is not None
    assert "<TARGET_HOST>" in poc_en
    assert "<AUTH_HEADER_OR_COOKIE>" in poc_en
    assert "<PARAM_VALUE>" in poc_en
    assert "/monitor/job/add" in poc_en
    assert "invokeTarget" in poc_en
    assert art_en["kind"] == "static_request_template"
    assert art_en["not_executed"] is True
    assert art_en["format"] == "curl"
    assert art_en["curl_command"] is not None and "POST" in art_en["curl_command"]
    assert art_en["http_raw"] is not None and art_en["http_raw"].startswith(
        "POST /monitor/job/add HTTP/1.1"
    )
    assert art_en["expected_observation"] == obs_en and obs_en is not None
    assert art_en["sandbox_provenance"] is None
    assert "src/main/java/com/demo/SysJobMapper.java:131" in art_en["evidence_refs"]
    assert len(steps_en) >= 3 and "POST /monitor/job/add" in steps_en[1]

    poc_zh, steps_zh, obs_zh, art_zh = synthesize_static_verification_template(
        finding, output_language="zh-CN"
    )
    assert poc_zh is not None and art_zh["not_executed"] is True
    assert obs_zh is not None and "未实际执行" in obs_zh
    assert any("授权测试环境" in step for step in steps_zh)


def test_synthesize_matches_route_matrix_without_inline_annotation():
    finding = CandidateFinding(
        finding_id="cand-route-matrix",
        author_agent_id="hunter-1",
        title="Missing authorization check on report export",
        vulnerability_type="idor",
        cwe_id="CWE-639",
        severity="high",
        file_path="backend/app/api/reports.py",
        line_start=42,
        line_end=48,
        symbol_name="export_report",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="source",
                file_path="backend/app/api/reports.py",
                line_start=42,
                line_end=45,
                symbol="export_report",
                code_snippet="def export_report(report_id: str):",
                explanation="Handler receives report_id directly.",
            ),
            EvidenceStep(
                step=2,
                role="sink",
                file_path="backend/app/services/report_svc.py",
                line_start=19,
                line_end=21,
                symbol="load_report",
                code_snippet="return db.get(Report, report_id)",
                explanation="Loads report without tenant check.",
            ),
        ],
        hard_gate_passed=True,
        critic_verdict="accepted",
    )
    route_matrix = [
        {
            "method": "GET",
            "path": "/api/v1/reports/{report_id}/export",
            "file_path": "backend/app/api/reports.py",
            "line": 40,
            "handler": "export_report",
            "framework": "fastapi",
        }
    ]
    poc, steps, obs, art = synthesize_static_verification_template(
        finding, route_matrix=route_matrix, output_language="en-US"
    )
    assert poc is not None
    assert "/api/v1/reports/<PARAM_VALUE>/export" in poc
    assert art["format"] == "curl"
    assert art["curl_command"] is not None
    assert art["http_raw"] is not None
    assert art["not_executed"] is True
    assert steps and obs


def test_synthesize_non_http_finding_never_fabricates_curl():
    finding = _make_non_http_finding()
    # Even if a @GetMapping route is co-located within 10 lines in the SAME file and
    # the explanation casually mentions an HTTP verb/path, a @PostConstruct startup hook
    # must NEVER fabricate a curl/Burp HTTP template.
    co_located_finding = finding.model_copy(
        update={
            "evidence_chain": [
                finding.evidence_chain[0].model_copy(
                    update={
                        "explanation": "Startup hook populates state later read by GET /status."
                    }
                ),
                finding.evidence_chain[1],
            ]
        }
    )
    co_located_routes = [
        {
            "method": "GET",
            "path": "/api/bootstrap/status",
            "file_path": "src/main/java/com/demo/BootstrapLoader.java",
            "line": 24,
            "handler": "status",
        },
        {
            "method": "POST",
            "path": "/api/admin/reload",
            "file_path": "src/main/java/com/demo/AdminController.java",
            "line": 15,
            "handler": "reload",
        },
    ]
    poc, steps, obs, art = synthesize_static_verification_template(
        co_located_finding, route_matrix=co_located_routes, output_language="zh-CN"
    )
    assert poc is None
    assert art["kind"] == "static_request_template"
    assert art["not_executed"] is True
    assert art["format"] == "steps"
    assert art["curl_command"] is None
    assert art["http_raw"] is None
    assert art["sandbox_provenance"] is None
    assert art["expected_observation"] == obs and obs is not None
    assert len(steps) >= 2 and any("BootstrapLoader.java:30" in s for s in steps)


def test_synthesize_multi_framework_and_rejected_fp_handling():
    go_finding = CandidateFinding(
        finding_id="cand-go",
        author_agent_id="hunter-1",
        title="Command argument reaches exec in Go handler",
        vulnerability_type="command_injection",
        cwe_id="CWE-78",
        severity="critical",
        file_path="cmd/server/routes.go",
        line_start=45,
        line_end=50,
        symbol_name="runTool",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="source",
                file_path="cmd/server/routes.go",
                line_start=40,
                line_end=45,
                symbol="runTool",
                code_snippet='router.POST("/api/tools/run", runTool)\ntarget := c.PostForm("target")',
                explanation="Go Gin route handler reads target.",
            ),
            EvidenceStep(
                step=2,
                role="sink",
                file_path="cmd/server/routes.go",
                line_start=48,
                line_end=50,
                symbol="runTool",
                code_snippet='exec.Command("sh", "-c", target)',
                explanation="Passes user value to shell.",
            ),
        ],
        hard_gate_passed=True,
        critic_verdict="accepted",
    )
    poc, steps, obs, art = synthesize_static_verification_template(
        go_finding, output_language="en-US"
    )
    assert poc is not None
    assert "POST /api/tools/run HTTP/1.1" in poc
    assert "target=<PARAM_VALUE>" in poc
    assert art["not_executed"] is True and art["format"] == "curl"
    assert steps and obs

    # recon_model entrypoints format (kind="route", symbol="DELETE /api/jobs/{id}")
    ep_finding = CandidateFinding(
        finding_id="cand-ep",
        author_agent_id="hunter-1",
        title="Missing auth check on job delete",
        vulnerability_type="idor",
        cwe_id="CWE-862",
        severity="high",
        file_path="api/jobs.py",
        line_start=20,
        line_end=25,
        symbol_name="delete_job",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="source",
                file_path="api/jobs.py",
                line_start=20,
                line_end=22,
                symbol="delete_job",
                code_snippet="def delete_job(job_id: str):",
                explanation="Handler accepts job_id.",
            )
        ],
        hard_gate_passed=True,
        critic_verdict="accepted",
    )
    poc_ep, _, _, art_ep = synthesize_static_verification_template(
        ep_finding,
        route_matrix=[
            {
                "file_path": "api/jobs.py",
                "line": 19,
                "symbol": "DELETE /api/jobs/{id}",
                "kind": "route",
            }
        ],
    )
    assert poc_ep is not None and "/api/jobs/<PARAM_VALUE>" in poc_ep
    assert art_ep["http_raw"] is not None and art_ep["http_raw"].startswith(
        "DELETE /api/jobs/<PARAM_VALUE> HTTP/1.1"
    )

    # Rejected FP returns empty template
    fp_finding = go_finding.model_copy(update={"critic_verdict": "rejected_fp"})
    poc_fp, steps_fp, obs_fp, art_fp = synthesize_static_verification_template(fp_finding)
    assert poc_fp is None and steps_fp == [] and obs_fp is None
    assert art_fp["not_executed"] is True and art_fp["format"] == "steps"


async def test_tier_c_static_accepts_template_stamps_artifact_and_strictly_rejects_poc_output(
    tmp_path: Path,
):
    sandbox = AsyncMock(spec=SandboxProtocol)
    ctx, index = _make_verifier_ctx(tmp_path, sandbox)
    try:
        finding = _make_spring_finding("f-static")
        await ctx.blackboard.add_finding(finding)
        tools = {
            t.name: t
            for t in assignment_tools(
                ctx, None, ["f-static"], allow_sandbox=True, context=_verifier_context(["f-static"])
            )
        }
        sub = tools["submit_artifact"]

        # 1. Strictly reject non-empty poc_output on tier_c_static
        rejected = await sub.run(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-static",
                    "verification_tier": "tier_c_static",
                    "verification_status": "confirmed",
                    "poc_output": "HTTP/1.1 200 OK fabricated response",
                    "remediation_guide": "Use parameterized query binding.",
                    "fix_diff": SAMPLE_FIX_DIFF,
                },
            }
        )
        assert rejected.is_error
        assert "invalid_evidence" in rejected.content
        assert "Omit poc_output for tier_c_static" in rejected.content

        # 2. Accept static curl + Burp raw HTTP template, reproduction_steps, expected_observation
        template = (
            "curl -i -X POST 'http://<TARGET_HOST>/monitor/job/add' -H 'Cookie: <SESSION_COOKIE>' "
            "--data 'invokeTarget=<PARAM_VALUE>'\n\n"
            "POST /monitor/job/add HTTP/1.1\n"
            "Host: <TARGET_HOST>\n"
            "Cookie: <SESSION_COOKIE>\n\n"
            "invokeTarget=<PARAM_VALUE>"
        )
        accepted = await sub.run(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-static",
                    "verification_tier": "tier_c_static",
                    "verification_status": "confirmed",
                    "poc_script": template,
                    "reproduction_steps": [
                        "Replace <TARGET_HOST> and <SESSION_COOKIE> in an authorized test environment.",
                        "Send POST /monitor/job/add with a controlled <PARAM_VALUE>.",
                    ],
                    "expected_observation": "Query behavior at SysJobMapper.java:131 changes based on input.",
                    "remediation_guide": "Use parameterized query binding.",
                    "fix_diff": SAMPLE_FIX_DIFF,
                },
            }
        )
        assert not accepted.is_error and accepted.terminal

        stored = await ctx.blackboard.get_finding("f-static")
        assert stored is not None
        assert stored.verification_tier == "tier_c_static"
        assert stored.poc_output is None
        assert stored.poc_script == template
        assert len(stored.reproduction_steps) == 2
        assert stored.expected_observation == (
            "Query behavior at SysJobMapper.java:131 changes based on input."
        )
        assert stored.verification_artifact is not None
        assert stored.verification_artifact["kind"] == "static_request_template"
        assert stored.verification_artifact["not_executed"] is True
        assert stored.verification_artifact["format"] == "curl"
        assert stored.verification_artifact["curl_command"] is not None
        assert stored.verification_artifact["http_raw"] is not None
        assert stored.verification_artifact["sandbox_provenance"] is None
    finally:
        index.close()


async def test_static_only_schema_exposes_template_fields_without_poc_output(tmp_path: Path):
    ctx, index = _make_verifier_ctx(tmp_path, sandbox=None)
    try:
        finding = _make_spring_finding("f-nosb")
        await ctx.blackboard.add_finding(finding)
        tools = {
            t.name: t
            for t in assignment_tools(
                ctx, None, ["f-nosb"], allow_sandbox=False, context=_verifier_context(["f-nosb"])
            )
        }
        schema = tools["submit_artifact"].to_openai_schema()["function"]["parameters"]
        payload_props = next(iter(schema["$defs"].values()))["properties"]
        assert "poc_script" in payload_props
        assert "reproduction_steps" in payload_props
        assert "expected_observation" in payload_props
        assert "poc_output" not in payload_props

        res = await tools["submit_artifact"].run(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-nosb",
                    "verification_tier": "tier_c_static",
                    "verification_status": "confirmed",
                    "reproduction_steps": [
                        "Inspect SysJobController.java:66 and SysJobMapper.java:131."
                    ],
                    "expected_observation": "SQL structure reflects untrusted invokeTarget.",
                    "remediation_guide": "Bind parameters.",
                    "fix_diff": SAMPLE_FIX_DIFF,
                },
            }
        )
        assert not res.is_error and res.terminal
        stored = await ctx.blackboard.get_finding("f-nosb")
        assert stored is not None
        assert stored.poc_output is None
        assert stored.verification_artifact is not None
        assert stored.verification_artifact["kind"] == "static_request_template"
        assert stored.verification_artifact["not_executed"] is True
        assert stored.verification_artifact["format"] == "steps"
    finally:
        index.close()


async def test_sandbox_verified_stamps_executed_artifact_and_tier_downgrade_clears_poc_output(
    tmp_path: Path,
):
    sandbox = AsyncMock(spec=SandboxProtocol)
    sandbox.spec = SandboxSpec(task_id="task-static-poc", profile=SandboxProfile.BASE)
    sandbox.exec = AsyncMock(
        return_value=ExecResult(
            exit_code=0,
            stdout="VERIFIED_OK\n",
            stderr="",
            duration_ms=5,
            timed_out=False,
            truncated=False,
        )
    )
    ctx, index = _make_verifier_ctx(tmp_path, sandbox)
    try:
        finding = _make_spring_finding("f-dyn")
        await ctx.blackboard.add_finding(finding)
        tools = {
            t.name: t
            for t in assignment_tools(
                ctx, None, ["f-dyn"], allow_sandbox=True, context=_verifier_context(["f-dyn"])
            )
        }
        exec_res = await tools["sandbox_exec"].run(
            {
                "script_language": "python",
                "script_content": "print('VERIFIED_OK')\n",
                "script_name": "check_sql",
            }
        )
        assert not exec_res.is_error
        sub_res = await tools["submit_artifact"].run(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-dyn",
                    "verification_tier": "tier_b_script",
                    "verification_status": "confirmed",
                    "remediation_guide": "Bind parameters.",
                    "fix_diff": SAMPLE_FIX_DIFF,
                },
            }
        )
        assert not sub_res.is_error
        stored = await ctx.blackboard.get_finding("f-dyn")
        assert stored is not None
        assert stored.verification_artifact is not None
        assert stored.verification_artifact["kind"] == "sandbox_executed"
        assert stored.verification_artifact["not_executed"] is False
        assert stored.verification_artifact["format"] == "script"
        prov = stored.verification_artifact["sandbox_provenance"]
        assert prov is not None
        assert prov["exit_code"] == 0
        assert prov["network_mode"] == "none"
        assert prov["image"] == SandboxProfile.BASE.image

        # Switching tier to tier_c_static via SubmitArtifactTool clears stale poc_output while keeping new static metadata
        direct_submit = SubmitArtifactTool(ctx)
        static_art = build_verification_artifact(
            stored.model_copy(
                update={"poc_script": None, "expected_observation": "Observed via static review."}
            ),
            not_executed=True,
        )
        downgraded = await direct_submit.run(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-dyn",
                    "verification_tier": "tier_c_static",
                    "verification_status": "confirmed",
                    "poc_output": "SHOULD_BE_STRIPPED_ON_STATIC",
                    "reproduction_steps": ["Verify parameter binding manually."],
                    "expected_observation": "Observed via static review.",
                    "verification_artifact": static_art,
                },
            }
        )
        assert not downgraded.is_error
        after = await ctx.blackboard.get_finding("f-dyn")
        assert after is not None
        assert after.poc_output is None
        assert after.poc_script is None
        assert after.expected_observation == "Observed via static review."
        assert after.verification_artifact == static_art

        # Direct SubmitArtifactTool same-tier update on tier_c_static also never stores poc_output
        same_tier = await direct_submit.run(
            {
                "artifact_type": "verification_record",
                "payload": {
                    "finding_id": "f-dyn",
                    "verification_tier": "tier_c_static",
                    "verification_status": "confirmed",
                    "poc_output": "FABRICATED_SAME_TIER_OUTPUT",
                },
            }
        )
        assert not same_tier.is_error
        after_same = await ctx.blackboard.get_finding("f-dyn")
        assert after_same is not None
        assert after_same.poc_output is None
        assert after_same.verification_artifact == static_art
    finally:
        index.close()


async def test_persistence_dataflow_path_artifact_hydration_and_api_serialization():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    try:
        user = User(
            id=str(uuid4()),
            email="sec@example.com",
            hashed_password="x",
            full_name="Sec",
            role="admin",
            is_active=True,
        )
        project = Project(
            id=str(uuid4()),
            name="Java Demo",
            description="Test project",
            source_type="zip",
            owner_id=user.id,
        )
        task_id = str(uuid4())
        task = AgentTask(
            id=task_id,
            project_id=project.id,
            created_by=user.id,
            name="Static PoC test",
            status="running",
            engine_version="v2",
        )
        async with session_factory() as db:
            db.add_all([user, project, task])
            await db.commit()

        finding = _make_spring_finding("cand-persist-1")
        poc_script, steps, obs, artifact = synthesize_static_verification_template(
            finding, output_language="zh-CN"
        )
        finding = finding.model_copy(
            update={
                "verification_tier": VerificationTier.TIER_C_STATIC,
                "verification_status": "confirmed",
                "poc_script": poc_script,
                # Even if a stray poc_output were present on tier_c_static, persistence must keep it None.
                "poc_output": "SHOULD_NOT_BE_PERSISTED",
                "reproduction_steps": steps,
                "expected_observation": obs,
                "verification_artifact": artifact,
                "remediation_guide": "Bind parameters.",
                "fix_diff": SAMPLE_FIX_DIFF,
            }
        )

        snapshot = AuditPipelineResult(
            task_id=task_id,
            status="completed",
            phase="reporting",
            repo_stats={},
            blackboard_notes={},
            slices=[],
            signals=[],
            findings=[finding],
            agent_nodes=[
                AgentTreeNodeRecord(
                    agent_id="orchestrator",
                    role="orchestrator",
                    name="Orchestrator",
                    depth=0,
                    status="completed",
                    findings_count=1,
                    duration_ms=100,
                )
            ],
            coverage=AuditCoverage(findings_confirmed=1),
            usage=AuditUsage(prompt_tokens=10, completion_tokens=5, total_tokens=15),
            security_score=80.0,
            warnings=[],
        )
        await sync_pipeline_state(session_factory, task_id, snapshot)

        async with session_factory() as db:
            row = (
                await db.execute(select(AgentFinding).where(AgentFinding.task_id == task_id))
            ).scalar_one()

        assert row.has_poc is True
        assert row.poc_code == poc_script
        assert row.poc_output is None
        assert row.poc_steps == steps
        assert isinstance(row.dataflow_path, list) and len(row.dataflow_path) == 3
        assert row.dataflow_path[0] == {
            "step": 1,
            "role": "source",
            "file_path": "src/main/java/com/demo/SysJobController.java",
            "line_start": 20,
            "line_end": 22,
            "symbol": "SysJobController",
            "explanation": "Controller class route prefix.",
        }
        assert row.dataflow_path[-1]["file_path"] == "src/main/java/com/demo/SysJobMapper.java"
        assert row.dataflow_path[-1]["line_start"] == 131
        assert row.finding_metadata["verification_artifact"] == artifact
        assert row.finding_metadata["expected_observation"] == obs

        # API serialization exposes verification_artifact, expected_observation, and dataflow_path
        serialized = _serialize_finding(row)
        assert serialized.has_poc is True
        assert serialized.poc_output is None
        assert serialized.verification_artifact == artifact
        assert serialized.expected_observation == obs
        assert serialized.dataflow_path == row.dataflow_path

        # Checkpoint hydration restores verification_artifact and expected_observation
        resumed = await load_resume_state(session_factory, task_id)
        hydrated_raw = resumed["blackboard"]["findings"]["cand-persist-1"]
        assert hydrated_raw["verification_artifact"] == artifact
        assert hydrated_raw["expected_observation"] == obs
        assert hydrated_raw.get("poc_output") is None
        revalidated = CandidateFinding.model_validate(hydrated_raw)
        assert revalidated.verification_artifact == artifact
        assert revalidated.expected_observation == obs
        assert revalidated.critic_verdict == CriticVerdict.ACCEPTED
    finally:
        await engine.dispose()
