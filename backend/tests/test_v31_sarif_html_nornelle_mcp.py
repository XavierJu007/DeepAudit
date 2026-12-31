"""Tests for ShadowLens v31.0 Wave 3B: SARIF codeFlows, HTML Report v3, PR suggestions, Nornelle/MCP, and BenchmarkLab v31."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.db.base import Base
from app.mcp import tools as mcp_tools
from app.mcp.protocol import INVALID_PARAMS, NOT_FOUND, PERMISSION_DENIED, MCPError
from app.models import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    CriticVerdict,
    FindingStatus,
    Project,
    ProjectMember,
    User,
    VerificationTier,
)
from app.services.audit_engine.benchmark_lab import run_v31_frontier_benchmark
from app.services.html_report_generator import (
    HTML_REPORT_CSP,
    generate_interactive_html_report,
)
from app.services.nornelle_whitebox import (
    _normalize_interproc_chain_hint,
    enrich_verifypack_payload,
)
from app.services.pr_audit_renderer import build_pr_annotations, render_pr_markdown
from app.services.sarif_export import export_task_sarif

_FAKE_SECRET = "sk-ant-api03-TESTSECRETVALUE1234567890"


def _sample_v31_findings() -> list[dict[str, Any]]:
    return [
        {
            "id": "f-oast",
            "title": "Blind SSRF via webhook URL",
            "severity": "critical",
            "issue_domain": "security",
            "vulnerability_type": "ssrf",
            "cwe_id": "CWE-918",
            "file_path": "app/webhook.py",
            "line_start": 28,
            "line_end": 32,
            "code_snippet": f'requests.get(url, headers={{"Authorization": "Bearer {_FAKE_SECRET}"}})',
            "verification_tier": "tier_a_live_verified",
            "fix_code": "validate_outbound_url(url)\nrequests.get(url, allow_redirects=False)",
            "verification_artifact": {
                "oast_proof": {
                    "verified": True,
                    "tier": "tier_a_live_verified",
                    "vuln_kind": "blind_ssrf",
                    "token": "oast-0123456789abcdef",
                    "protocols_observed": ["dns", "http", "ldap", "rmi", "tcp-smtp"],
                    "events": [
                        {
                            "protocol": "dns",
                            "timestamp": "2026-12-31T00:00:01Z",
                            "peer": "172.18.0.5",
                            "detail": f"A oast-0123456789abcdef.oast.shadowlens.internal key={_FAKE_SECRET}",
                        },
                        {
                            "protocol": "http",
                            "timestamp": "2026-12-31T00:00:02Z",
                            "peer": "172.18.0.5",
                            "detail": "GET /oast-0123456789abcdef",
                        },
                    ],
                    "hit_count": 2,
                    "elapsed_ms": 142.5,
                    "network_isolated": True,
                    "error": None,
                },
                "patch_verification": {
                    "patch_status": "patch_verified",
                    "applied_diff": (
                        "--- a/app/webhook.py\n"
                        "+++ b/app/webhook.py\n"
                        "@@ -28,1 +28,2 @@\n"
                        f"-requests.get(url, headers={{'X-Key': '{_FAKE_SECRET}'}})\n"
                        "+validate_outbound_url(url)\n"
                        "+requests.get(url, allow_redirects=False)\n"
                    ),
                },
                "step_locations": [
                    {
                        "file": "/workspace/app/routes.py",
                        "line": 12,
                        "symbol": "post_webhook",
                        "role": "source",
                        "access_path": "req.body.callback_url",
                        "dispatch_kind": None,
                        "snippet": "url = req.body.callback_url",
                    },
                    {
                        "file": "app/dispatcher.py",
                        "line": 44,
                        "symbol": "WebhookService.send",
                        "role": "propagator",
                        "access_path": "dto.callback_url",
                        "dispatch_kind": "di_injection",
                        "snippet": "self.client.fetch(dto.callback_url)",
                    },
                    {
                        "file": "app/webhook.py",
                        "line": 28,
                        "symbol": "fetch",
                        "role": "sink",
                        "access_path": "dto.callback_url",
                        "dispatch_kind": "virtual_dispatch",
                        "snippet": f"requests.get(url) # {_FAKE_SECRET}",
                    },
                ],
            },
        },
        {
            "id": "f-sym",
            "title": "SQLi filter bypassed via no-space comment payload",
            "severity": "high",
            "issue_domain": "security",
            "vulnerability_type": "sqli",
            "cwe_id": "CWE-89",
            "file_path": "app/query.py",
            "line_start": 17,
            "code_snippet": "cursor.execute('SELECT * FROM t WHERE a=' + x)",
            "finding_metadata": {
                "symbolic_proof": {
                    "status": "sat_bypass_proven",
                    "solver": "z3",
                    "witness_input": f"'/**/OR/**/1=1--{_FAKE_SECRET}",
                    "unsat_core": [],
                    "sink_kind": "sql_injection",
                    "predicates_count": 2,
                    "elapsed_ms": 18.4,
                    "notes": ["z3 model verified"],
                    "reason": "no-space comment bypasses space filter",
                }
            },
        },
        {
            "id": "f-sym-unsat",
            "title": "Anchored allowlist blocks injection",
            "severity": "low",
            "issue_domain": "security",
            "vulnerability_type": "sqli",
            "cwe_id": "CWE-89",
            "file_path": "app/safe_query.py",
            "line_start": 9,
            "symbolic_proof": {
                "status": "unsat_guarded",
                "solver": "z3",
                "witness_input": None,
                "unsat_core": ["regex_fullmatch(^[a-zA-Z0-9_]+$)"],
                "sink_kind": "sql_injection",
                "predicates_count": 1,
                "elapsed_ms": 7.2,
                "notes": [],
                "reason": "anchored allowlist excludes SQL metacharacters",
            },
        },
        {
            "id": "f-native-redos",
            "title": "Heap overflow and catastrophic regex",
            "severity": "high",
            "issue_domain": "security",
            "vulnerability_type": "buffer_overflow",
            "cwe_id": "CWE-122",
            "file_path": "native/parser.c",
            "line_start": 88,
            "verification_artifact": {
                "native_crash_proof": {
                    "verified": True,
                    "tier": "tier_a_live_verified",
                    "mode": "c_cpp_asan",
                    "sanitizer": "asan+ubsan",
                    "error_type": "heap-buffer-overflow",
                    "crash_frames": [
                        "#0 0x401234 in parse_hdr parser.c:88",
                        "#1 0x401500 in main main.c:12",
                    ],
                    "witness_input": "AAAA" * 16,
                    "timing_curve": None,
                    "elapsed_ms": 310.0,
                    "image": "deepaudit/sandbox-native:latest",
                    "error": None,
                },
                "redos_proof": {
                    "verified": True,
                    "tier": "tier_a_live_verified",
                    "mode": "redos_probe",
                    "sanitizer": "redos",
                    "error_type": "catastrophic_backtracking",
                    "crash_frames": [],
                    "witness_input": "a" * 22 + "!",
                    "timing_curve": {
                        "lengths": [10, 14, 18, 22],
                        "timings_ms": [0.4, 6.2, 98.5, None],
                        "timed_out_at": 22,
                        "growth_ratio": 15.9,
                        "catastrophic": True,
                    },
                    "elapsed_ms": 1120.0,
                    "image": "local-subprocess",
                    "error": None,
                },
                "browser_proof": {
                    "verified": True,
                    "tier": "tier_a_live_verified",
                    "canary_triggered": True,
                    "mode": "dom_xss",
                    "evidence_summary": "Canary fired on hash navigation",
                },
            },
        },
    ]


def test_sarif_v31_codeflows_fixes_fingerprints_and_redaction() -> None:
    task = {"id": "task-sarif-v31"}
    doc = export_task_sarif(task, _sample_v31_findings(), kind="agent", tool_version="4.1.0")
    raw = json.dumps(doc)
    assert _FAKE_SECRET not in raw
    assert doc["version"] == "2.1.0"

    results = doc["runs"][0]["results"]
    assert len(results) == 4

    # 1. codeFlows + physicalLocation + message carrying role/symbol/access_path/dispatch_kind
    r0 = results[0]
    assert r0["partialFingerprints"]["primaryLocationLineHash"]
    assert "codeFlows" in r0
    thread_locs = r0["codeFlows"][0]["threadFlows"][0]["locations"]
    assert len(thread_locs) == 3
    assert thread_locs[0]["location"]["physicalLocation"]["artifactLocation"]["uri"] == "app/routes.py"
    assert "source" in thread_locs[0]["location"]["message"]["text"]
    assert "post_webhook" in thread_locs[0]["location"]["message"]["text"]
    assert "access_path=req.body.callback_url" in thread_locs[0]["location"]["message"]["text"]
    assert "dispatch_kind=di_injection" in thread_locs[1]["location"]["message"]["text"]
    assert "dispatch_kind=virtual_dispatch" in thread_locs[2]["location"]["message"]["text"]

    # 2. fixes uses verified unified diff when patch_verified
    assert "fixes" in r0
    inserted = r0["fixes"][0]["artifactChanges"][0]["replacements"][0]["insertedContent"]["text"]
    assert "validate_outbound_url(url)" in inserted
    assert "--- a/app/webhook.py" in inserted

    # 3. Redacted v31 proof properties
    assert r0["properties"]["oast_proof"]["verified"] is True
    assert r0["properties"]["oast_proof"]["protocols_observed"] == ["dns", "http", "ldap", "rmi", "tcp-smtp"]
    assert results[1]["properties"]["symbolic_proof"]["status"] == "sat_bypass_proven"
    assert results[2]["properties"]["symbolic_proof"]["status"] == "unsat_guarded"
    assert results[3]["properties"]["native_crash_proof"]["error_type"] == "heap-buffer-overflow"
    assert results[3]["properties"]["redos_proof"]["timing_curve"]["catastrophic"] is True
    assert results[3]["properties"]["browser_proof"]["verified"] is True


def test_html_report_v3_cards_csp_xss_and_node_check() -> None:
    task = {"id": "t-v3", "project_name": "ShadowLens v31", "status": "completed"}
    repo_stats = {
        "regression_summary": {
            "new_count": 3,
            "fixed_count": 2,
            "persisted_count": 4,
            "reopened_count": 1,
            "verified_patch_count": 2,
        },
        "call_chains": [
            {
                "severity": "critical",
                "cwe_id": "CWE-78",
                "entrypoint_label": "handle",
                "sink_label": "exec",
                "access_path": "dto.cmd",
                "dispatch_hops": [{"edge_kind": "di_injection"}],
                "hops": [
                    {"file_path": "app/a.py", "line": 10, "symbol": "handle", "edge_kind": "entrypoint"},
                    {"file_path": "app/b.py", "line": 22, "symbol": "exec", "edge_kind": "di_injection"},
                ],
            }
        ],
    }
    doc = generate_interactive_html_report(
        task,
        _sample_v31_findings(),
        repo_stats=repo_stats,
        locale="en-US",
    )

    assert _FAKE_SECRET not in doc
    assert f'<meta http-equiv="Content-Security-Policy" content="{HTML_REPORT_CSP}">' in doc
    assert "fonts.googleapis.com" not in doc.lower()
    assert not re.search(r"<script[^>]+src\s*=", doc, re.IGNORECASE)
    assert not re.search(r"<link[^>]+href\s*=", doc, re.IGNORECASE)

    # OAST Multi-Protocol Timeline card
    assert "OAST Multi-Protocol Timeline" in doc
    assert "oast-0123456789abcdef" in doc
    assert "Network Isolated" in doc
    for proto in ("DNS", "HTTP", "LDAP", "RMI", "TCP-SMTP"):
        assert f">{proto}<" in doc

    # Z3 Symbolic Proof cards
    assert "Symbolic Constraint Proof (Z3)" in doc
    assert "sat_bypass_proven" in doc
    assert "unsat_guarded" in doc
    assert "regex_fullmatch(^[a-zA-Z0-9_]+$)" in doc

    # Native crash stack & ReDoS SVG sparkline
    assert "Native Sanitizer Crash Proof" in doc
    assert "heap-buffer-overflow" in doc
    assert "parse_hdr parser.c:88" in doc
    assert "ReDoS Backtracking Timing Curve" in doc
    assert 'class="redos-sparkline-svg"' in doc
    assert "15.90x" in doc
    assert "n=22: TO" in doc

    # Field-sensitive hop pills
    assert "path: req.body.callback_url" in doc
    assert "path: dto.cmd" in doc
    assert ">di_injection<" in doc
    assert ">virtual_dispatch<" in doc

    # Regression delta summary banner
    assert 'id="regression-delta"' in doc
    assert "Regression Delta" in doc
    assert "Verified Patches" in doc

    # Without regression_summary metadata, banner is omitted
    doc_no_reg = generate_interactive_html_report(task, _sample_v31_findings(), locale="en-US")
    assert 'id="regression-delta"' not in doc_no_reg

    # Node syntax check on inline script
    scripts = re.findall(r"<script\b[^>]*>(.*?)</script>", doc, re.DOTALL | re.IGNORECASE)
    assert len(scripts) == 2
    json.loads(scripts[0])
    js_code = scripts[1]
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert forbidden not in js_code
    node_bin = shutil.which("node")
    if node_bin:
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tf:
            tf.write(js_code)
            tmp_js = Path(tf.name)
        try:
            proc = subprocess.run(
                [node_bin, "--check", str(tmp_js)], capture_output=True, text=True, check=False
            )
            assert proc.returncode == 0, f"node --check failed: {proc.stderr}"
        finally:
            tmp_js.unlink(missing_ok=True)


def test_html_report_v3_strict_xss_escaping() -> None:
    xss = "<script>alert('v31')</script>"
    xss2 = '"><img src=x onerror=alert(31)>'
    finding = {
        "id": "xss-v31",
        "title": "XSS check",
        "severity": "critical",
        "issue_domain": "security",
        "file_path": "a.py",
        "line_start": 1,
        "verification_artifact": {
            "oast_proof": {
                "verified": True,
                "vuln_kind": xss,
                "token": xss2,
                "protocols_observed": [xss],
                "events": [{"protocol": xss, "timestamp": xss2, "peer": xss, "detail": xss2}],
                "hit_count": 1,
                "elapsed_ms": 1.0,
                "network_isolated": False,
                "error": xss,
            },
            "symbolic_proof": {
                "status": "sat_bypass_proven",
                "solver": xss,
                "witness_input": xss2,
                "unsat_core": [xss],
                "sink_kind": xss2,
                "predicates_count": 1,
                "elapsed_ms": 1.0,
                "notes": [xss],
                "reason": xss2,
            },
            "native_crash_proof": {
                "verified": True,
                "sanitizer": xss,
                "error_type": xss2,
                "crash_frames": [xss, xss2],
                "witness_input": xss,
                "elapsed_ms": 1.0,
                "image": xss2,
                "error": xss,
            },
            "step_locations": [
                {
                    "file": "a.py",
                    "line": 1,
                    "symbol": xss,
                    "role": "source",
                    "access_path": xss2,
                    "dispatch_kind": xss,
                    "snippet": xss2,
                }
            ],
        },
    }
    doc = generate_interactive_html_report({"id": "t-xss"}, [finding], locale="en-US")
    assert xss not in doc
    assert xss2 not in doc
    assert "&lt;script&gt;alert(&#x27;v31&#x27;)&lt;/script&gt;" in doc
    json_match = re.search(
        r'<script id="shadowlens-data" type="application/json">(.*?)</script>', doc, re.DOTALL
    )
    assert json_match is not None
    assert "<" not in json_match.group(1) and ">" not in json_match.group(1)


def test_pr_audit_renderer_v31_suggestions_and_badges() -> None:
    findings = _sample_v31_findings()
    md = render_pr_markdown(findings, fail_on="high", base_ref="main", head_ref="feat/v31")
    assert _FAKE_SECRET not in md
    assert "suggestion\n" in md
    assert "validate_outbound_url(url)" in md
    assert "<summary>GitHub/GitLab Suggestion (patch_verified)</summary>" in md
    assert "<summary>Suggested Patch (patch_verified)</summary>" in md
    assert "OAST (DNS/HTTP/LDAP/RMI/TCP-SMTP)" in md
    assert "Z3: sat_bypass_proven" in md
    assert "Z3: unsat_guarded" in md
    assert "ASan/UBSan" in md
    assert "ReDoS (15.9x)" in md
    assert "Browser Live (dom_xss)" in md

    # Single-hunk verified unified diff without fix_code also yields a suggestion block
    diff_only = {
        "id": "f-diff-only",
        "title": "Command injection",
        "severity": "high",
        "file_path": "app/cmd.py",
        "line_start": 10,
        "patch_status": "patch_verified",
        "fix_diff": (
            "--- a/app/cmd.py\n"
            "+++ b/app/cmd.py\n"
            "@@ -10,1 +10,1 @@\n"
            "-os.system(cmd)\n"
            "+subprocess.run(['echo', cmd], check=True)\n"
        ),
    }
    md_diff = render_pr_markdown([diff_only])
    assert "```suggestion\nsubprocess.run(['echo', cmd], check=True)\n```" in md_diff

    annotations = build_pr_annotations(findings, max_annotations=10)
    joined_msgs = "\n".join(a["message"] for a in annotations)
    assert "OAST (DNS/HTTP/LDAP/RMI/TCP-SMTP)" in joined_msgs
    assert "Z3: sat_bypass_proven" in joined_msgs


def test_nornelle_whitebox_additive_v31_verifypack_fields() -> None:
    finding = _sample_v31_findings()[0]
    v29_base = {
        "status": "verified",
        "verifypack_id": "VP-123",
        "route": "POST /api/webhook",
    }
    enriched = enrich_verifypack_payload(
        finding,
        v29_base,
        roots=("/workspace",),
    )
    # All v29 keys preserved untouched.
    assert enriched["status"] == "verified"
    assert enriched["verifypack_id"] == "VP-123"
    assert enriched["route"] == "POST /api/webhook"
    # Additive v31 fields attached & scrubbed.
    assert enriched["oast_proof"]["verified"] is True
    assert enriched["oast_proof"]["token"] == "oast-0123456789abcdef"
    assert _FAKE_SECRET not in json.dumps(enriched)
    assert len(enriched["step_locations"]) == 3
    assert enriched["step_locations"][0]["file"] == "app/routes.py"
    assert enriched["step_locations"][0]["access_path"] == "req.body.callback_url"

    # Interproc chain hint preserves access_path / dispatch_hops / step_locations additively.
    hint = _normalize_interproc_chain_hint(
        {
            "source_file": "/workspace/a.py",
            "sink_file": "/workspace/b.py",
            "sink_line": 22,
            "sink_kind": "cmd_exec",
            "severity": "high",
            "access_path": "dto.cmd",
            "dispatch_hops": [{"edge_kind": "di_injection", "framework": "spring"}],
            "step_locations": [
                {
                    "file": "/workspace/a.py",
                    "line": 10,
                    "symbol": "handle",
                    "role": "source",
                    "access_path": "dto.cmd",
                    "dispatch_kind": "di_injection",
                    "snippet": f"secret={_FAKE_SECRET}",
                }
            ],
        },
        ("/workspace",),
    )
    assert hint["access_path"] == "dto.cmd"
    assert hint["dispatch_hops"][0]["edge_kind"] == "di_injection"
    assert hint["step_locations"][0]["file"] == "a.py"
    assert _FAKE_SECRET not in json.dumps(hint)


@pytest.mark.asyncio
async def test_mcp_v31_tools_compare_tasks_and_symbolic_prover(tmp_path: Path) -> None:
    specs = mcp_tools.list_tool_specs()
    names = {s["name"] for s in specs}
    assert len(specs) == 20
    assert {"shadowlens_compare_tasks", "shadowlens_prove_sanitizer_bypass"} <= names

    db_url = f"sqlite+aiosqlite:///{tmp_path / 'mcp_v31.db'}"
    engine = create_async_engine(db_url)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    try:
        async with sessions() as db:
            owner = User(id="u-owner", email="owner@ex.com", hashed_password="x", full_name="Owner", role="user")
            viewer = User(id="u-viewer", email="viewer@ex.com", hashed_password="x", full_name="Viewer", role="user")
            outsider = User(id="u-out", email="out@ex.com", hashed_password="x", full_name="Out", role="user")
            proj_a = Project(id="p-a", name="Project A", owner_id="u-owner")
            proj_b = Project(id="p-b", name="Project B", owner_id="u-out")
            mem = ProjectMember(id="m-1", project_id="p-a", user_id="u-viewer", role="viewer")
            t_base = AgentTask(id="t-base", project_id="p-a", status=AgentTaskStatus.COMPLETED, created_by="u-owner")
            t_curr = AgentTask(id="t-curr", project_id="p-a", status=AgentTaskStatus.COMPLETED, created_by="u-owner")
            t_other = AgentTask(id="t-other", project_id="p-b", status=AgentTaskStatus.COMPLETED, created_by="u-out")

            f_base_persist = AgentFinding(
                id="fb-1",
                task_id="t-base",
                vulnerability_type="sqli",
                severity="high",
                title="SQLi A",
                description="desc",
                file_path="app/a.py",
                line_start=10,
                code_snippet="cur.execute('SELECT ' + x)",
                status=FindingStatus.NEW,
                critic_verdict=CriticVerdict.ACCEPTED,
                verification_tier=VerificationTier.UNVERIFIED,
            )
            f_base_fixed = AgentFinding(
                id="fb-2",
                task_id="t-base",
                vulnerability_type="xss",
                severity="medium",
                title="XSS B",
                description="desc",
                file_path="app/b.py",
                line_start=5,
                code_snippet="return f'<div>{u}</div>'",
                status=FindingStatus.NEW,
                critic_verdict=CriticVerdict.ACCEPTED,
            )
            f_base_closed = AgentFinding(
                id="fb-3",
                task_id="t-base",
                vulnerability_type="ssrf",
                severity="high",
                title="SSRF C",
                description="desc",
                file_path="app/c.py",
                line_start=20,
                code_snippet="requests.get(url)",
                status=FindingStatus.FIXED,
                critic_verdict=CriticVerdict.ACCEPTED,
            )
            f_curr_persist = AgentFinding(
                id="fc-1",
                task_id="t-curr",
                vulnerability_type="sqli",
                severity="high",
                title="SQLi A",
                description=f"desc {_FAKE_SECRET}",
                file_path="app/a.py",
                line_start=14,
                code_snippet="cur.execute('SELECT ' + x)",
                status=FindingStatus.NEW,
                critic_verdict=CriticVerdict.ACCEPTED,
                finding_metadata={"patch_verification": {"patch_status": "patch_verified"}},
            )
            f_curr_new = AgentFinding(
                id="fc-2",
                task_id="t-curr",
                vulnerability_type="cmd_exec",
                severity="critical",
                title="Cmd D",
                description="desc",
                file_path="app/d.py",
                line_start=3,
                code_snippet="os.system(cmd)",
                status=FindingStatus.NEW,
                critic_verdict=CriticVerdict.ACCEPTED,
            )
            f_curr_reopen = AgentFinding(
                id="fc-3",
                task_id="t-curr",
                vulnerability_type="ssrf",
                severity="high",
                title="SSRF C",
                description="desc",
                file_path="app/c.py",
                line_start=20,
                code_snippet="requests.get(url)",
                status=FindingStatus.NEW,
                critic_verdict=CriticVerdict.ACCEPTED,
            )
            db.add_all(
                [
                    owner,
                    viewer,
                    outsider,
                    proj_a,
                    proj_b,
                    mem,
                    t_base,
                    t_curr,
                    t_other,
                    f_base_persist,
                    f_base_fixed,
                    f_base_closed,
                    f_curr_persist,
                    f_curr_new,
                    f_curr_reopen,
                ]
            )
            await db.commit()

            cmp_res = await mcp_tools.execute_tool_payload(
                "shadowlens_compare_tasks",
                {"task_id": "t-curr", "baseline_task_id": "t-base"},
                db,
                viewer,
            )
            assert _FAKE_SECRET not in json.dumps(cmp_res)
            assert cmp_res["project_id"] == "p-a"
            assert cmp_res["summary"]["new_count"] >= 1
            assert cmp_res["summary"]["fixed_count"] >= 1
            assert cmp_res["summary"]["persisted_count"] >= 1
            assert cmp_res["summary"]["reopened_count"] == 1
            assert cmp_res["summary"]["verified_patch_count"] == 1

            # Cross-project baseline refused with NOT_FOUND
            with pytest.raises(MCPError) as cross_exc:
                await mcp_tools.execute_tool_payload(
                    "shadowlens_compare_tasks",
                    {"task_id": "t-curr", "baseline_task_id": "t-other"},
                    db,
                    owner,
                )
            assert cross_exc.value.code == NOT_FOUND

            # Outsider refused with PERMISSION_DENIED
            with pytest.raises(MCPError) as auth_exc:
                await mcp_tools.execute_tool_payload(
                    "shadowlens_compare_tasks",
                    {"task_id": "t-curr", "baseline_task_id": "t-base"},
                    db,
                    outsider,
                )
            assert auth_exc.value.code == PERMISSION_DENIED

            # shadowlens_prove_sanitizer_bypass: real Z3 bypass & unsat proof
            sat_res = await mcp_tools.execute_tool_payload(
                "shadowlens_prove_sanitizer_bypass",
                {
                    "code": 'def f(x: str) -> bool:\n    return " " not in x and len(x) <= 24\n',
                    "sink_kind": "sql_injection",
                    "language": "python",
                    "timeout_ms": 1500,
                },
                db,
                viewer,
            )
            assert sat_res["status"] == "sat_bypass_proven"
            assert isinstance(sat_res["witness_input"], str)
            assert " " not in sat_res["witness_input"]

            unsat_res = await mcp_tools.execute_tool_payload(
                "shadowlens_prove_sanitizer_bypass",
                {
                    "code": 'import re\ndef ok(x: str) -> bool:\n    return bool(re.fullmatch(r"^[a-zA-Z0-9_]+$", x))\n',
                    "sink_kind": "sql_injection",
                },
                db,
                viewer,
            )
            assert unsat_res["status"] == "unsat_guarded"
            assert unsat_res["unsat_core"]

            # Input validation guards
            with pytest.raises(MCPError) as bad_var:
                await mcp_tools.execute_tool_payload(
                    "shadowlens_prove_sanitizer_bypass",
                    {"code": "def f(x): return True", "sink_kind": "sql_injection", "var_name": "x; rm -rf /"},
                    db,
                    viewer,
                )
            assert bad_var.value.code == INVALID_PARAMS

            with pytest.raises(MCPError) as bad_lang:
                await mcp_tools.execute_tool_payload(
                    "shadowlens_prove_sanitizer_bypass",
                    {"code": "def f(x): return True", "sink_kind": "sql_injection", "language": "brainfuck"},
                    db,
                    viewer,
                )
            assert bad_lang.value.code == INVALID_PARAMS
    finally:
        await engine.dispose()


def test_v31_frontier_benchmark_metrics() -> None:
    scorecard = run_v31_frontier_benchmark()
    print("\n=== ShadowLens v31.0 Frontier Benchmark Scorecard ===")
    print(json.dumps(scorecard, indent=2))

    raw = json.dumps(scorecard)
    assert "/Users/" not in raw
    assert "/home/" not in raw
    assert "/var/folders/" not in raw

    assert scorecard["version"] == "v31.0"
    assert scorecard["passed"] is True, f"v31 frontier benchmark failed: {scorecard}"
    metrics = scorecard["metrics"]
    assert metrics["checks_passed"] == 6
    assert metrics["checks_total"] == 6
    assert metrics["field_sensitive_positive_hit"] is True
    assert metrics["sibling_negative_control_clean"] is True
    assert metrics["dispatch_di_recall"] == 1.0
    assert metrics["closure_async_recall"] == 1.0
    assert metrics["symbolic_accuracy"] == 1.0
    assert metrics["redos_catastrophic_detected"] is True
    assert metrics["incremental_hit_ratio"] >= 0.99


def test_sarif_rejects_traversal_and_tracks_patch_verification_status() -> None:
    task = {"id": "t-sarif-sec"}
    items = [
        {
            "id": "f-trav",
            "title": "Traversal path",
            "severity": "high",
            "file_path": "../../outside.py",
            "line_start": 5,
            "fix_code": "safe()",
            "verification_artifact": {
                "step_locations": [{"file": "../secret.py", "line": 1, "symbol": "leak"}]
            },
        },
        {
            "id": "f-failed-patch",
            "title": "Failed patch omitted",
            "severity": "high",
            "file_path": "app/a.py",
            "line_start": 10,
            "fix_code": "broken()",
            "verification_artifact": {
                "patch_verification": {"patch_status": "patch_failed", "applied_diff": "--- a/a.py"}
            },
        },
        {
            "id": "f-verified",
            "title": "Verified patch",
            "severity": "high",
            "file_path": "app/b.py",
            "line_start": 12,
            "verification_artifact": {
                "patch_verification": {"patch_status": "patch_verified", "applied_diff": "+ok()"}
            },
        },
        {
            "id": "f-legacy",
            "title": "Legacy unverified suggestion",
            "severity": "medium",
            "file_path": "app/c.py",
            "line_start": 3,
            "fix_code": "legacy()",
        },
    ]
    sarif = export_task_sarif(task, items, kind="agent")
    results = sarif["runs"][0]["results"]
    assert "locations" not in results[0]
    assert "physicalLocation" not in results[0]["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"]
    assert "../secret.py" not in json.dumps(results[0])
    assert "fixes" not in results[0]
    assert "fixes" not in results[1]
    assert results[2]["fixes"][0]["properties"]["patch_verified"] is True
    assert results[3]["fixes"][0]["properties"]["patch_verified"] is False
