"""Tests for Wave 4B (v32): IDE diagnostics exporter, CLI v2, and CI workflow."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import yaml

from app.cli import shadowlens_cli
from app.services.ide_diagnostics_exporter import (
    LSP_SCHEMA,
    VSCODE_MATCHER_SCHEMA,
    export_ide_diagnostics,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
AUDIT_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "shadowlens-audit.yml"

SECRET_OPENAI = "sk-proj-testsecret999999999999"
SECRET_GITHUB = "ghp_supersecretvalue1234567890"
SECRET_AWS = "AKIAIOSFODNN7EXAMPLE"


def _assert_no_secrets(payload_text: str, *extras: str) -> None:
    for secret in (SECRET_OPENAI, SECRET_GITHUB, SECRET_AWS, "hunter2password", *extras):
        if secret:
            assert secret not in payload_text, f"Leaked secret marker: {secret!r}"


def test_export_ide_diagnostics_lsp_severity_hops_and_verified_quickfix():
    verified_diff = (
        "--- a/app/repo.py\n"
        "+++ b/app/repo.py\n"
        "@@ -1,3 +1,3 @@\n"
        " def run_sql(cur, q):\n"
        '-    return cur.execute(f"SELECT * FROM users WHERE name={q}")\n'
        '+    return cur.execute("SELECT * FROM users WHERE name=%s", (q,))\n'
    )
    insertion_diff = (
        "--- a/app/util.py\n"
        "+++ b/app/util.py\n"
        "@@ -2,0 +3,2 @@\n"
        "+import shlex\n"
        "+safe = shlex.quote(arg)\n"
    )
    deletion_diff = (
        "--- a/app/cleanup.py\n"
        "+++ b/app/cleanup.py\n"
        "@@ -4,1 +4,0 @@\n"
        "-debug_token = 'abc'\n"
    )
    traversal_diff = (
        "--- a/app/safe.py\n"
        "+++ b/../../etc/passwd\n"
        "@@ -1,1 +1,1 @@\n"
        "-old\n"
        "+pwned\n"
    )
    multi_hunk_diff = (
        "--- a/app/multi.py\n"
        "+++ b/app/multi.py\n"
        "@@ -2,1 +2,1 @@\n"
        "-bad_one()\n"
        "+good_one()\n"
        "@@ -10,1 +10,1 @@\n"
        "-bad_two()\n"
        f'+good_two(token="{SECRET_GITHUB}")\n'
    )

    findings = [
        {
            "id": "f-crit",
            "title": f"SQL Injection token={SECRET_OPENAI}",
            "description": f"User input reaches SQL sink with key {SECRET_AWS}",
            "severity": "critical",
            "cwe_id": "CWE-89",
            "vulnerability_type": "sql_injection",
            "file_path": "/workspace/app/repo.py",
            "line_start": 2,
            "line_end": 2,
            "column_start": 5,
            "column_end": 62,
            "verification_tier": "tier_a_live_verified",
            "finding_metadata": {
                "step_locations": [
                    {
                        "file": "app/routes.py",
                        "line": 10,
                        "column": 5,
                        "symbol": "search_endpoint",
                        "role": "source",
                        "access_path": "request.args['q']",
                        "snippet": f"q = request.args['q']  # {SECRET_GITHUB}",
                    },
                    {
                        "file": "../../etc/shadow",
                        "line": 1,
                        "symbol": "escape_attempt",
                        "role": "propagator",
                    },
                    {
                        "file": "app/repo.py",
                        "line": 2,
                        "symbol": "run_sql",
                        "role": "sink",
                        "dispatch_kind": "direct_call",
                    },
                ],
                "patch_verification": {
                    "patch_status": "patch_verified",
                    "applied_diff": verified_diff,
                },
            },
        },
        {
            "id": "f-med-insert",
            "title": "Command argument quoting missing",
            "severity": "medium",
            "vulnerability_type": "command_injection",
            "file_path": "app/util.py",
            "line_start": 3,
            "finding_metadata": {
                "patch_verification": {
                    "patch_status": "patch_verified",
                    "applied_diff": insertion_diff,
                }
            },
        },
        {
            "id": "f-low-delete",
            "title": "Debug credential left in source",
            "severity": "low",
            "file_path": "app/cleanup.py",
            "line_start": 4,
            "finding_metadata": {
                "patch_verification": {
                    "patch_status": "patch_verified",
                    "applied_diff": deletion_diff,
                }
            },
        },
        {
            "id": "f-info-multi",
            "title": "Informational multi-hunk fix",
            "severity": "info",
            "file_path": "app/multi.py",
            "line_start": 2,
            "finding_metadata": {
                "patch_verification": {
                    "patch_status": "patch_verified",
                    "applied_diff": multi_hunk_diff,
                }
            },
        },
        {
            "id": "f-failed-patch",
            "title": "Failed patch must not emit quickfix",
            "severity": "high",
            "cwe_id": "CWE-79",
            "file_path": "app/safe.py",
            "line_start": 1,
            "fix_code": verified_diff,
            "finding_metadata": {
                "patch_verification": {"patch_status": "patch_tests_failed"},
            },
        },
        {
            "id": "f-traversal-patch",
            "title": "Traversal patch must be dropped",
            "severity": "high",
            "file_path": "app/safe.py",
            "line_start": 1,
            "finding_metadata": {
                "patch_verification": {
                    "patch_status": "patch_verified",
                    "applied_diff": traversal_diff,
                }
            },
        },
        {
            "id": "f-suppressed",
            "title": "Suppressed finding",
            "severity": "critical",
            "file_path": "app/ignored.py",
            "line_start": 1,
            "status": "false_positive",
        },
        {
            "id": "f-rejected",
            "title": "Rejected finding",
            "severity": "critical",
            "file_path": "app/ignored2.py",
            "line_start": 1,
            "critic_verdict": "rejected_fp",
        },
        {
            "id": "f-bad-path",
            "title": "Traversal finding path skipped",
            "severity": "high",
            "file_path": "../../etc/passwd",
            "line_start": 1,
        },
    ]

    doc = export_ide_diagnostics(findings, format="lsp", task_id=f"task-{SECRET_OPENAI}")
    raw = json.dumps(doc)
    _assert_no_secrets(raw)

    assert doc["schema"] == LSP_SCHEMA
    assert doc["format"] == "lsp"
    assert doc["source"] == "ShadowLens"
    assert doc["total_findings"] == 6
    assert doc["summary"] == {
        "error": 3,
        "warning": 1,
        "info": 1,
        "hint": 1,
        "with_related_info": 1,
        "with_quickfix": 4,
    }

    by_id = {d["data"]["finding_id"]: d for d in doc["diagnostics"]}
    assert set(by_id) == {
        "f-crit",
        "f-med-insert",
        "f-low-delete",
        "f-info-multi",
        "f-failed-patch",
        "f-traversal-patch",
    }

    crit = by_id["f-crit"]
    assert crit["uri"] == "file:///app/repo.py"
    assert crit["range"] == {
        "start": {"line": 1, "character": 4},
        "end": {"line": 1, "character": 61},
    }
    assert crit["severity"] == 1
    assert crit["code"] == "CWE-89"
    assert crit["source"] == "ShadowLens"
    assert crit["data"]["proof_tier"] == "tier_a_live_verified"
    assert crit["data"]["patch_status"] == "patch_verified"
    assert "[REDACTED]" in crit["message"]
    assert len(crit["relatedInformation"]) == 3
    assert crit["relatedInformation"][0]["location"]["uri"] == "file:///app/routes.py"
    assert crit["relatedInformation"][0]["location"]["range"]["start"] == {"line": 9, "character": 4}
    assert "search_endpoint" in crit["relatedInformation"][0]["message"]
    assert "access_path=request.args['q']" in crit["relatedInformation"][0]["message"]
    # Traversal step path falls back to diagnostic URI rather than emitting file:///../../etc/shadow
    assert crit["relatedInformation"][1]["location"]["uri"] == "file:///app/repo.py"
    assert "dispatch_kind=direct_call" in crit["relatedInformation"][2]["message"]

    assert by_id["f-med-insert"]["severity"] == 2
    assert by_id["f-med-insert"]["code"] == "shadowlens/command-injection"
    assert by_id["f-low-delete"]["severity"] == 3
    assert by_id["f-info-multi"]["severity"] == 4
    assert by_id["f-failed-patch"]["severity"] == 1
    assert by_id["f-failed-patch"]["code"] == "CWE-79"

    # publishDiagnostics grouping omits duplicate `uri` inside each entry
    assert "file:///app/repo.py" in doc["diagnostics_by_uri"]
    assert "uri" not in doc["diagnostics_by_uri"]["file:///app/repo.py"][0]

    # CodeActions strictly reflect verified, safe unified diffs
    actions_by_uri = {
        next(iter(act["edit"]["changes"])): act for act in doc["code_actions"]
    }
    assert set(actions_by_uri) == {
        "file:///app/repo.py",
        "file:///app/util.py",
        "file:///app/cleanup.py",
        "file:///app/multi.py",
    }
    repo_action = actions_by_uri["file:///app/repo.py"]
    assert repo_action["kind"] == "quickfix"
    assert repo_action["isPreferred"] is True
    assert repo_action["edit"]["changes"]["file:///app/repo.py"] == [
        {
            "range": {"start": {"line": 1, "character": 0}, "end": {"line": 2, "character": 0}},
            "newText": '    return cur.execute("SELECT * FROM users WHERE name=%s", (q,))\n',
        }
    ]
    util_edit = actions_by_uri["file:///app/util.py"]["edit"]["changes"]["file:///app/util.py"][0]
    assert util_edit == {
        "range": {"start": {"line": 2, "character": 0}, "end": {"line": 2, "character": 0}},
        "newText": "import shlex\nsafe = shlex.quote(arg)\n",
    }
    cleanup_edit = actions_by_uri["file:///app/cleanup.py"]["edit"]["changes"]["file:///app/cleanup.py"][0]
    assert cleanup_edit == {
        "range": {"start": {"line": 3, "character": 0}, "end": {"line": 4, "character": 0}},
        "newText": "",
    }
    multi_edits = actions_by_uri["file:///app/multi.py"]["edit"]["changes"]["file:///app/multi.py"]
    assert len(multi_edits) == 2
    assert multi_edits[0]["range"] == {"start": {"line": 1, "character": 0}, "end": {"line": 2, "character": 0}}
    assert multi_edits[1]["range"] == {"start": {"line": 9, "character": 0}, "end": {"line": 10, "character": 0}}
    assert "[REDACTED]" in multi_edits[1]["newText"]


def test_export_ide_diagnostics_vscode_matcher_and_invalid_format():
    findings = [
        {
            "id": "v1",
            "file_path": "src/auth.py",
            "line_start": 14,
            "column_start": 9,
            "severity": "high",
            "cwe_id": "CWE-287",
            "title": "Auth bypass password=hunter2password",
            "proof_tier": "tier_a_live_verified",
        },
        {
            "id": "v2",
            "file_path": "src/perf.py",
            "line_start": 40,
            "severity": "medium",
            "vulnerability_type": "n_plus_one",
            "title": "N+1 DB query",
        },
        {
            "id": "v3",
            "file_path": "src/style.py",
            "line_start": 5,
            "severity": "low",
            "title": "Unused variable",
        },
        {
            "id": "v4",
            "file_path": "src/skip.py",
            "line_start": 1,
            "severity": "critical",
            "title": "Suppressed",
            "status": "accepted_risk",
        },
    ]
    doc = export_ide_diagnostics(findings, format="vscode_matcher", task_id="task-vm")
    _assert_no_secrets(json.dumps(doc))
    assert doc["schema"] == VSCODE_MATCHER_SCHEMA
    assert doc["format"] == "vscode_matcher"
    assert doc["total_entries"] == 3
    assert doc["entries"][0] == {
        "file": "src/auth.py",
        "line": 14,
        "col": 9,
        "severity": "error",
        "code": "CWE-287",
        "message": "Auth bypass password=[REDACTED]",
        "proof_tier": "tier_a_live_verified",
    }
    assert doc["entries"][1]["severity"] == "warning"
    assert doc["entries"][1]["col"] == 1
    assert doc["entries"][1]["code"] == "shadowlens/n-plus-one"
    assert doc["entries"][1]["proof_tier"] is None
    assert doc["entries"][2]["severity"] == "info"
    assert doc["problem_matcher"]["owner"] == "shadowlens"

    with pytest.raises(ValueError, match="Unsupported IDE diagnostics format"):
        export_ide_diagnostics(findings, format="invalid")  # type: ignore[arg-type]


def test_cli_v32_help_and_scan(tmp_path, capsys):
    for cmd in (
        "scan",
        "diff",
        "compare",
        "benchmark",
        "doctor",
        "export-sarif",
        "export-patch",
        "export-ide-diagnostics",
    ):
        with pytest.raises(SystemExit) as exc:
            shadowlens_cli.main([cmd, "--help"])
        assert exc.value.code == 0
        assert f"shadowlens {cmd}" in capsys.readouterr().out

    # Local file scan
    src = tmp_path / "vuln.py"
    src.write_text("import pickle\n\ndef f(x):\n    return pickle.loads(x)\n", encoding="utf-8")
    assert shadowlens_cli.main(["scan", "--file", str(src), "--local", "--json"]) == 0
    local_out = json.loads(capsys.readouterr().out)
    assert local_out["llm_used"] is False
    assert local_out["total_findings"] >= 1

    # Conflicting / missing args fail with exit 1
    assert shadowlens_cli.main(["scan"]) == 1
    assert shadowlens_cli.main(["scan", "--file", str(src), "--project-id", "proj-1"]) == 1
    _ = capsys.readouterr()

    # Remote project scan
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/api/v1/agent-tasks/":
            return httpx.Response(200, json={"id": "task-scan-1", "status": "completed", "findings_count": 0})
        return httpx.Response(404, json={"detail": "Not found"})

    assert (
        shadowlens_cli.main(
            [
                "scan",
                "--project-id",
                "proj-1",
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                "tok-scan",
                "--json",
            ],
            transport=httpx.MockTransport(handler),
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["id"] == "task-scan-1"


def test_cli_v32_compare_and_benchmark(tmp_path, capsys):
    raw_token = "tok-cmp-bench-123"

    def compare_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/agent-tasks/head-1/compare/base-1"
        assert request.url.params.get("persist") == "false"
        return httpx.Response(
            200,
            json={
                "base_task_id": "base-1",
                "target_task_id": "head-1",
                "summary": {
                    "new_count": 1,
                    "reopened_count": 1,
                    "fixed_count": 2,
                    "persisted_count": 0,
                },
                "new": [
                    {
                        "severity": "high",
                        "cwe_id": "CWE-89",
                        "file_path": "app/db.py",
                        "line_start": 10,
                        "title": "New SQLi",
                    }
                ],
                "reopened": [
                    {
                        "severity": "medium",
                        "cwe_id": "CWE-79",
                        "file_path": "app/view.py",
                        "line_start": 4,
                        "title": "Reopened XSS",
                    }
                ],
                "fixed": [],
                "persisted": [],
            },
        )

    md_out = tmp_path / "compare.md"
    code = shadowlens_cli.main(
        [
            "compare",
            "--task-id",
            "head-1",
            "--baseline-task-id",
            "base-1",
            "--no-persist",
            "--fail-on",
            "critical,high",
            "--summary-md",
            str(md_out),
            "--base-url",
            "https://shadowlens.example.com",
            "--token",
            raw_token,
        ],
        transport=httpx.MockTransport(compare_handler),
    )
    assert code == 2
    assert "ShadowLens Compare FAIL" in capsys.readouterr().out
    assert "New SQLi" in md_out.read_text(encoding="utf-8")

    # Pass when threshold only matches critical
    assert (
        shadowlens_cli.main(
            [
                "compare",
                "--task-id",
                "head-1",
                "--baseline-task-id",
                "base-1",
                "--no-persist",
                "--fail-on",
                "critical",
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
            ],
            transport=httpx.MockTransport(compare_handler),
        )
        == 0
    )
    assert "ShadowLens Compare PASS" in capsys.readouterr().out

    def bench_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/api/v1/benchmark-lab/runs":
            assert request.url.params.get("suite") == "offline"
            return httpx.Response(200, json={"runs": [{"run_id": "r1"}]})
        if request.method == "POST" and request.url.path == "/api/v1/benchmark-lab/run-offline":
            assert request.url.params.get("suite") == "offline"
            return httpx.Response(200, json={"run_id": "r2", "suite": "offline", "status": "completed"})
        if request.method == "GET" and request.url.path == "/api/v1/benchmark-lab/compare":
            assert request.url.params.get("project_id") == "proj-1"
            assert request.url.params.get("limit") == "10"
            return httpx.Response(200, json={"groups": [{"model": "m1"}]})
        return httpx.Response(404, json={"detail": "Not found"})

    transport = httpx.MockTransport(bench_handler)
    assert (
        shadowlens_cli.main(
            [
                "benchmark",
                "--action",
                "runs",
                "--suite",
                "offline",
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
            ],
            transport=transport,
        )
        == 0
    )
    assert "count=1" in capsys.readouterr().out

    assert (
        shadowlens_cli.main(
            [
                "benchmark",
                "--action",
                "run",
                "--suite",
                "offline",
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
                "--json",
            ],
            transport=transport,
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["run_id"] == "r2"

    assert (
        shadowlens_cli.main(
            [
                "benchmark",
                "--action",
                "compare",
                "--project-id",
                "proj-1",
                "--limit",
                "10",
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
            ],
            transport=transport,
        )
        == 0
    )
    assert "groups=1" in capsys.readouterr().out


def test_cli_v32_export_sarif_patch_and_ide_diagnostics(tmp_path, capsys):
    raw_token = "tok-export-v32"
    verified_diff = (
        "--- a/app/db.py\n"
        "+++ b/app/db.py\n"
        "@@ -1,1 +1,1 @@\n"
        f'-API_KEY = "{SECRET_OPENAI}"\n'
        '+API_KEY = os.environ["API_KEY"]\n'
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/agent-tasks/task-42/export/sarif":
            return httpx.Response(
                200,
                json={
                    "version": "2.1.0",
                    "runs": [
                        {
                            "tool": {"driver": {"name": "ShadowLens"}},
                            "results": [
                                {
                                    "ruleId": "shadowlens/secret",
                                    "level": "error",
                                    "message": {"text": f"Leaked {SECRET_GITHUB}"},
                                }
                            ],
                        }
                    ],
                },
            )
        if request.url.path == "/api/v1/agent-tasks/task-42":
            return httpx.Response(
                200,
                json={
                    "id": "task-42",
                    "repo_stats": {
                        "patch_verification": {
                            "f-ok": {"patch_status": "patch_verified", "applied_diff": verified_diff},
                            "f-bad": {"patch_status": "patch_tests_failed"},
                        }
                    },
                },
            )
        if request.url.path == "/api/v1/agent-tasks/task-42/findings":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "f-ok",
                        "title": f"Hardcoded key {SECRET_OPENAI}",
                        "severity": "critical",
                        "cwe_id": "CWE-798",
                        "file_path": "app/db.py",
                        "line_start": 1,
                        "status": "confirmed",
                        "verification_tier": "tier_a_live_verified",
                    },
                    {
                        "id": "f-bad",
                        "title": "Unverified fix",
                        "severity": "medium",
                        "file_path": "app/other.py",
                        "line_start": 5,
                        "fix_code": "--- a/app/other.py\n+++ b/app/other.py\n@@ -5,1 +5,1 @@\n-a\n+b\n",
                        "status": "new",
                    },
                ],
            )
        return httpx.Response(404, json={"detail": "Not found"})

    transport = httpx.MockTransport(handler)

    # export-sarif remote + symlink refusal
    sarif_out = tmp_path / "task.sarif"
    assert (
        shadowlens_cli.main(
            [
                "export-sarif",
                "--task-id",
                "task-42",
                "-o",
                str(sarif_out),
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
            ],
            transport=transport,
        )
        == 0
    )
    sarif_text = sarif_out.read_text(encoding="utf-8")
    _assert_no_secrets(sarif_text)
    assert json.loads(sarif_text)["version"] == "2.1.0"
    _ = capsys.readouterr()

    # export-sarif offline
    local_findings = tmp_path / "findings.json"
    local_findings.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "id": "lf-1",
                        "title": f"SQLi {SECRET_GITHUB}",
                        "severity": "high",
                        "cwe_id": "CWE-89",
                        "file_path": "app/q.py",
                        "line_start": 7,
                        "finding_metadata": {
                            "step_locations": [
                                {"file": "app/q.py", "line": 7, "symbol": "run", "role": "sink"}
                            ]
                        },
                    }
                ],
                "patch_verification": {
                    "lf-1": {
                        "patch_status": "patch_verified",
                        "applied_diff": "--- a/app/q.py\n+++ b/app/q.py\n@@ -7,1 +7,1 @@\n-bad()\n+good()\n",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    assert shadowlens_cli.main(["export-sarif", "--findings-json", str(local_findings)]) == 0
    offline_sarif = capsys.readouterr().out
    _assert_no_secrets(offline_sarif)
    assert json.loads(offline_sarif)["version"] == "2.1.0"

    # export-patch --verified-only
    patch_out = tmp_path / "verified.patch"
    assert (
        shadowlens_cli.main(
            [
                "export-patch",
                "--task-id",
                "task-42",
                "--verified-only",
                "-o",
                str(patch_out),
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
            ],
            transport=transport,
        )
        == 0
    )
    patch_text = patch_out.read_text(encoding="utf-8")
    _assert_no_secrets(patch_text)
    assert "finding=f-ok status=patch_verified" in patch_text
    assert "f-bad" not in patch_text
    _ = capsys.readouterr()

    # export-ide-diagnostics remote LSP
    lsp_out = tmp_path / "ide.lsp.json"
    assert (
        shadowlens_cli.main(
            [
                "export-ide-diagnostics",
                "--task-id",
                "task-42",
                "--format",
                "lsp",
                "-o",
                str(lsp_out),
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
            ],
            transport=transport,
        )
        == 0
    )
    lsp_doc = json.loads(lsp_out.read_text(encoding="utf-8"))
    _assert_no_secrets(json.dumps(lsp_doc))
    assert lsp_doc["total_findings"] == 2
    assert lsp_doc["summary"]["with_quickfix"] == 1
    assert lsp_doc["code_actions"][0]["kind"] == "quickfix"
    _ = capsys.readouterr()

    # export-ide-diagnostics offline LSP + vscode_matcher stdout lines
    assert (
        shadowlens_cli.main(
            ["export-ide-diagnostics", "--findings-json", str(local_findings), "--format", "lsp"]
        )
        == 0
    )
    offline_lsp = json.loads(capsys.readouterr().out)
    _assert_no_secrets(json.dumps(offline_lsp))
    assert offline_lsp["summary"]["with_related_info"] == 1
    assert offline_lsp["summary"]["with_quickfix"] == 1

    assert (
        shadowlens_cli.main(
            [
                "export-ide-diagnostics",
                "--findings-json",
                str(local_findings),
                "--format",
                "vscode_matcher",
            ]
        )
        == 0
    )
    matcher_out = capsys.readouterr().out
    _assert_no_secrets(matcher_out)
    assert matcher_out.startswith("app/q.py:7:1: error [CWE-89] SQLi [REDACTED]")

    # Symlink refusal on export-sarif / export-ide-diagnostics
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(victim)
    assert (
        shadowlens_cli.main(
            ["export-sarif", "--findings-json", str(local_findings), "-o", str(link)]
        )
        == 1
    )
    assert (
        shadowlens_cli.main(
            ["export-ide-diagnostics", "--findings-json", str(local_findings), "-o", str(link)]
        )
        == 1
    )
    assert victim.read_text(encoding="utf-8") == "keep"
    _ = capsys.readouterr()


def test_shadowlens_audit_workflow_yaml_and_least_privilege():
    assert AUDIT_WORKFLOW_PATH.is_file()
    raw = AUDIT_WORKFLOW_PATH.read_text(encoding="utf-8")
    doc = yaml.safe_load(raw)
    assert isinstance(doc, dict)

    triggers = doc.get("on")
    assert isinstance(triggers, dict)
    assert {"workflow_dispatch", "pull_request"} <= set(triggers)

    assert doc.get("permissions") == {
        "contents": "read",
        "security-events": "write",
    }

    job = doc["jobs"]["shadowlens-audit"]
    assert "vars.SHADOWLENS_ENABLED == 'true'" in job["if"]
    assert "workflow_dispatch" in job["if"]

    steps = job["steps"]
    checkout = [s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@")]
    assert checkout and checkout[0]["with"]["persist-credentials"] is False

    upload = [s for s in steps if str(s.get("uses", "")).startswith("github/codeql-action/upload-sarif@v3")]
    assert upload and upload[0]["with"]["sarif_file"] == "shadowlens.sarif"

    assert "scripts/shadowlens_cli.py" in raw
    assert "export-ide-diagnostics" in raw
    assert "echo ${{ secrets.SHADOWLENS_TOKEN }}" not in raw
    assert "echo $SHADOWLENS_TOKEN" not in raw
    assert SECRET_OPENAI not in raw and SECRET_GITHUB not in raw
