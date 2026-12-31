"""Unit and LIVE Docker integration tests for Wave 11C deep sandbox, Joern, and gosec fixes."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from docker.errors import DockerException, ImageNotFound

from app.services.audit_engine.intelligence.backends.joern import (
    _END,
    _JOERN_ENV,
    _START,
    JoernBackend,
)
from app.services.audit_engine.sandbox import (
    ExecResult,
    PersistentSandbox,
    SandboxImageRouter,
    SandboxProfile,
    SandboxSpec,
)
from app.services.audit_engine.sandbox.client import create_docker_client
from app.services.audit_engine.sast.runner import _GOSEC_ENV, BaselineSastRunner

GO_STDLIB_VULN = """\
package main

import (
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

func runDiagnostic(target string) ([]byte, error) {
	return exec.Command("sh", "-c", "echo "+target).CombinedOutput()
}

func readExport(baseDir, name string) ([]byte, error) {
	f, err := os.Open(filepath.Join(baseDir, name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

func main() {
	http.HandleFunc("/diag", func(w http.ResponseWriter, r *http.Request) {
		out, _ := runDiagnostic(r.URL.Query().Get("target"))
		_, _ = w.Write(out)
	})
	_ = http.ListenAndServe(":8080", nil)
}
"""

GO_UNVENDORED_MAIN = """\
package main

import (
	"net/http"
	"os/exec"

	"github.com/gin-gonic/gin"
)

func main() {
	r := gin.Default()
	r.GET("/run", func(c *gin.Context) {
		q := c.Query("q")
		_, _ = exec.Command("sh", "-c", q).CombinedOutput()
	})
	_ = http.ListenAndServe(":8080", nil)
}
"""

JAVA_SQLI_FIXTURE = """\
public class UserController {
    public String getParameter(String name) {
        return name;
    }

    public void executeQuery(String sql) {}

    public void handleRequest() {
        String user = getParameter("user");
        String query = "SELECT * FROM users WHERE name = '" + user + "'";
        executeQuery(query);
    }
}
"""

PYTHON_CMDI_FIXTURE = """\
import os


def handle():
    user = input("name: ")
    cmd = "echo " + user
    os.system(cmd)
"""


def _exec_result(
    stdout: str = "",
    code: int = 0,
    stderr: str = "",
    *,
    timed_out: bool = False,
) -> ExecResult:
    return ExecResult(
        exit_code=code,
        stdout=stdout,
        stderr=stderr,
        duration_ms=1,
        timed_out=timed_out,
        truncated=False,
    )


def _require_docker_image(image: str):
    try:
        client = create_docker_client()
    except DockerException as exc:
        pytest.skip(f"Docker daemon unavailable: {exc}")
    try:
        client.images.get(image)
    except ImageNotFound:
        client.close()
        pytest.skip(f"Required Docker sandbox image missing locally: {image}")
    return client


# ---------------------------------------------------------------------------
# Unit tests (no Docker required)
# ---------------------------------------------------------------------------


async def test_gosec_command_uses_offline_env_bounded_concurrency_and_excludes():
    captured_gosec: dict = {}

    async def execute(cmd, **kwargs):
        if cmd[0] == "rg":
            return _exec_result("cmd/server/main.go\0go.mod\0")
        if cmd[0] == "find":
            return _exec_result("/opt/rules/semgrep/go\n")
        if cmd[0] == "sh":
            return _exec_result(code=0 if cmd[-1] == "gosec" else 1)
        if cmd[0] == "semgrep":
            return _exec_result('{"results": [], "errors": []}')
        if cmd[0] == "gitleaks":
            return _exec_result()
        if cmd[0] == "osv-scanner":
            return _exec_result(code=127, stderr="no offline version of the OSV database")
        if cmd[0] == "gosec":
            captured_gosec["cmd"] = cmd
            captured_gosec["env"] = kwargs.get("env")
            return _exec_result(
                json.dumps(
                    {
                        "Golang errors": {},
                        "Issues": [
                            {
                                "rule_id": "G204",
                                "severity": "MEDIUM",
                                "cwe": {"id": "78"},
                                "file": "/workspace/cmd/server/main.go",
                                "line": "12",
                                "details": "Subprocess launched with tainted input",
                                "code": 'exec.Command("sh", "-c", q)',
                            }
                        ],
                        "Stats": {"files": 1, "lines": 20, "nosec": 0, "found": 1},
                    }
                )
            )
        raise AssertionError(f"Unexpected command: {cmd!r}")

    sandbox = AsyncMock()
    sandbox.exec.side_effect = execute
    sandbox.read_work_file.return_value = b"[]"

    report = await BaselineSastRunner(sandbox).run()
    assert report.errors == []
    assert "gosec" in report.tools_executed
    assert len(report.signals) == 1
    assert report.signals[0].tool_name == "gosec"
    assert report.signals[0].rule_id == "G204"

    cmd = captured_gosec["cmd"]
    assert "-fmt=json" in cmd
    assert "-no-fail" in cmd
    assert "-exclude-generated" in cmd
    assert "-tests=false" in cmd
    assert "-concurrency=1" in cmd
    assert "-exclude-dir" in cmd and "vendor" in cmd and "testdata" in cmd
    assert cmd[-1] == "./..."

    env = captured_gosec["env"]
    assert env == _GOSEC_ENV
    assert env["GOCACHE"] == "/tmp/gocache"
    assert env["GOMODCACHE"] == "/tmp/gomodcache"
    assert env["GOPROXY"] == "off"
    assert env["GOSUMDB"] == "off"
    assert env["GOTOOLCHAIN"] == "local"
    assert env["GOMAXPROCS"] == "2"


async def test_gosec_serializes_with_semgrep_while_preserving_lightweight_concurrency():
    heavy_active = 0
    heavy_peak = 0
    total_active = 0
    total_peak = 0

    async def execute(cmd, **kwargs):
        nonlocal heavy_active, heavy_peak, total_active, total_peak
        total_active += 1
        total_peak = max(total_peak, total_active)
        is_heavy = cmd[0] in {"semgrep", "gosec"}
        if is_heavy:
            heavy_active += 1
            heavy_peak = max(heavy_peak, heavy_active)
        try:
            if cmd[0] in {"semgrep", "gosec", "gitleaks"}:
                await asyncio.sleep(0.02)
            if cmd[0] == "rg":
                return _exec_result("main.go\0")
            if cmd[0] == "find":
                return _exec_result("/opt/rules/semgrep/go\n")
            if cmd[0] == "sh":
                return _exec_result(code=0 if cmd[-1] == "gosec" else 1)
            if cmd[0] == "semgrep":
                return _exec_result('{"results": [], "errors": []}')
            if cmd[0] == "gitleaks":
                return _exec_result()
            if cmd[0] == "gosec":
                return _exec_result('{"Golang errors": {}, "Issues": [], "Stats": {"files": 1}}')
            raise AssertionError(f"Unexpected command: {cmd!r}")
        finally:
            if is_heavy:
                heavy_active -= 1
            total_active -= 1

    sandbox = AsyncMock()
    sandbox.exec.side_effect = execute
    sandbox.read_work_file.return_value = b"[]"

    report = await BaselineSastRunner(sandbox).run()
    assert report.errors == []
    assert {"semgrep", "gosec", "gitleaks"} <= set(report.tools_executed)
    assert heavy_peak == 1, "semgrep and gosec must not overlap inside the 1 GiB sandbox"
    assert total_peak == 2, "lightweight scanners must still overlap with semgrep"


async def test_gosec_unbuildable_offline_module_skips_cleanly():
    async def execute(cmd, **kwargs):
        if cmd[0] == "rg":
            return _exec_result("main.go\0go.mod\0")
        if cmd[0] == "find":
            return _exec_result("/opt/rules/semgrep/go\n")
        if cmd[0] == "sh":
            return _exec_result(code=0 if cmd[-1] == "gosec" else 1)
        if cmd[0] == "semgrep":
            return _exec_result('{"results": [], "errors": []}')
        if cmd[0] == "gitleaks":
            return _exec_result()
        if cmd[0] == "osv-scanner":
            return _exec_result(code=127, stderr="no offline version")
        if cmd[0] == "gosec":
            return _exec_result(
                json.dumps(
                    {
                        "Golang errors": {
                            ".": [
                                {
                                    "line": 0,
                                    "column": 0,
                                    "error": "go: go.mod requires go >= 1.99 (GOTOOLCHAIN=local)",
                                }
                            ]
                        },
                        "Issues": [],
                        "Stats": {"files": 0, "lines": 0, "nosec": 0, "found": 0},
                    }
                )
            )
        raise AssertionError(f"Unexpected command: {cmd!r}")

    sandbox = AsyncMock()
    sandbox.exec.side_effect = execute
    sandbox.read_work_file.return_value = b"[]"

    report = await BaselineSastRunner(sandbox).run()
    assert report.errors == []
    assert "gosec" not in report.tools_executed
    assert "gosec" in report.tools_skipped
    assert "go >= 1.99" in report.tools_skipped["gosec"]


async def test_joern_passes_exec_tmpdir_env_filters_log4j_and_detects_jar_version():
    envs_seen: dict[str, dict] = {}
    row = {
        "rule_id": "joern/sql-injection",
        "severity": "high",
        "cwe_id": "CWE-89",
        "message": "Taint reaches executeQuery",
        "steps": [
            {
                "file_path": "UserController.java",
                "line": 9,
                "symbol": "getParameter",
                "code": 'this.getParameter("user")',
            },
            {
                "file_path": "UserController.java",
                "line": 11,
                "symbol": "executeQuery",
                "code": "this.executeQuery(query)",
            },
        ],
    }

    async def execute(cmd, **kwargs):
        if cmd[:2] == ["sh", "-c"]:
            if "command -v" in cmd[2]:
                return _exec_result()
            if "io.joern.joern-cli-" in cmd[2]:
                return _exec_result("io.joern.joern-cli-4.0.583.jar\n")
            return _exec_result()
        if cmd[0] == "joern-parse":
            envs_seen["joern-parse"] = kwargs.get("env")
            return _exec_result()
        if cmd == ["test", "-s", "/work/.joern/cpg.bin"]:
            return _exec_result()
        if cmd == ["rm", "/work/.joern/building"]:
            return _exec_result()
        if cmd == ["joern", "--script", "/work/.joern/query.sc"]:
            envs_seen["joern"] = kwargs.get("env")
            return _exec_result(
                "\n".join(
                    [
                        "[INFO ] initialising from existing storage (/work/.joern/cpg.bin)",
                        _START,
                        "[INFO ] Attempting to determine flows to empty list of sinks.",
                        json.dumps(row),
                        "[INFO ] Attempting to determine flows to empty list of sinks.",
                        _END,
                    ]
                )
            )
        raise AssertionError(f"Unexpected command: {cmd!r}")

    sandbox = AsyncMock()
    sandbox.exec.side_effect = execute

    backend = JoernBackend()
    assert await backend._detect_version(sandbox) == "4.0.583"

    build_res = await backend.build(sandbox, ["java"], timeout=30)
    assert build_res.available and build_res.built and not build_res.errors
    assert envs_seen["joern-parse"] == _JOERN_ENV
    assert "-Djava.io.tmpdir=/var/tmp" in envs_seen["joern-parse"]["JAVA_TOOL_OPTIONS"]

    taint_res = await backend.run_taint_analysis(sandbox, timeout=30)
    assert taint_res.available and taint_res.built and not taint_res.errors
    assert taint_res.warnings == [], (
        f"Expected zero Log4j malformed warnings, got {taint_res.warnings}"
    )
    assert len(taint_res.flows) == 1
    assert taint_res.flows[0].cwe_id == "CWE-89"
    assert envs_seen["joern"] == _JOERN_ENV


# ---------------------------------------------------------------------------
# LIVE Docker integration tests
# ---------------------------------------------------------------------------


def test_live_router_selects_deep_sandbox_without_degradation():
    client = _require_docker_image("deepaudit/sandbox-deep:latest")
    try:
        selection = SandboxImageRouter(client=client).route(["java"], engine_mode="deep_joern")
        assert selection.profile == SandboxProfile.DEEP
        assert selection.image == "deepaudit/sandbox-deep:latest"
        assert selection.degraded is False
        assert selection.fallback_notice is None
    finally:
        client.close()


async def test_live_docker_gosec_stdlib_vuln_fast_and_produces_findings(tmp_path: Path):
    client = _require_docker_image("deepaudit/sandbox-jvm-go:latest")
    repo = tmp_path / "go-stdlib-vuln"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/stdlibvuln\n\ngo 1.22\n", encoding="utf-8")
    (repo / "main.go").write_text(GO_STDLIB_VULN, encoding="utf-8")

    task_id = f"v11c-gosec-stdlib-{uuid4().hex[:8]}"
    spec = SandboxSpec(
        task_id=task_id,
        profile=SandboxProfile.JVM_GO,
        image="deepaudit/sandbox-jvm-go:latest",
    )
    try:
        async with PersistentSandbox(spec, repo, client=client) as sandbox:
            t0 = time.monotonic()
            report = await BaselineSastRunner(sandbox).run(["go"])
            elapsed = time.monotonic() - t0
            assert report.errors == [], f"Unexpected baseline errors: {report.errors}"
            assert "gosec" in report.tools_executed
            gosec_signals = [s for s in report.signals if s.tool_name == "gosec"]
            assert gosec_signals, f"Expected real gosec findings, got: {report.signals}"
            rule_ids = {s.rule_id for s in gosec_signals}
            assert any(rid.startswith("G") for rid in rule_ids), rule_ids
            assert {"G204", "G304"} & rule_ids, f"Expected G204/G304 in {rule_ids}"
            assert elapsed < 15.0, f"Offline stdlib Go baseline took {elapsed:.2f}s (expected <15s)"
    finally:
        client.close()


async def test_live_docker_gosec_unvendored_and_enterprise_go_fast_no_hang(tmp_path: Path):
    client = _require_docker_image("deepaudit/sandbox-jvm-go:latest")
    try:
        # 1. Unvendored external-dependency Go module (no vendor/, no go.sum)
        unvendored = tmp_path / "go-unvendored"
        unvendored.mkdir()
        (unvendored / "go.mod").write_text(
            "module example.com/unvendored\n\ngo 1.22\n\n"
            "require github.com/gin-gonic/gin v1.10.0\n",
            encoding="utf-8",
        )
        (unvendored / "main.go").write_text(GO_UNVENDORED_MAIN, encoding="utf-8")

        spec_unv = SandboxSpec(
            task_id=f"v11c-gosec-unv-{uuid4().hex[:8]}",
            profile=SandboxProfile.JVM_GO,
            image="deepaudit/sandbox-jvm-go:latest",
        )
        async with PersistentSandbox(spec_unv, unvendored, client=client) as sandbox:
            t0 = time.monotonic()
            report = await BaselineSastRunner(sandbox).run(["go"])
            elapsed = time.monotonic() - t0
            assert report.errors == [], f"Unexpected unvendored errors: {report.errors}"
            assert elapsed < 15.0, f"Unvendored Go baseline took {elapsed:.2f}s (expected <15s)"
            gosec_signals = [s for s in report.signals if s.tool_name == "gosec"]
            assert any(s.rule_id == "G204" for s in gosec_signals), gosec_signals

        # 2. Multi-package enterprise Go layout with local replace modules + concurrent semgrep
        enterprise = tmp_path / "go-enterprise"
        (enterprise / "cmd/server").mkdir(parents=True)
        (enterprise / "internal/service").mkdir(parents=True)
        (enterprise / "third_party/stub").mkdir(parents=True)
        (enterprise / "go.mod").write_text(
            "module enterprise-demo\n\ngo 1.22\n\n"
            "require example.com/stub v1.0.0\n\n"
            "replace example.com/stub => ./third_party/stub\n",
            encoding="utf-8",
        )
        (enterprise / "third_party/stub/go.mod").write_text(
            "module example.com/stub\n\ngo 1.22\n", encoding="utf-8"
        )
        (enterprise / "third_party/stub/stub.go").write_text(
            "package stub\n\ntype Client struct{}\n", encoding="utf-8"
        )
        (enterprise / "internal/service/export.go").write_text(
            'package service\n\nimport (\n\t"os"\n\t"os/exec"\n\t"path/filepath"\n)\n\n'
            "func Run(target string) ([]byte, error) {\n"
            '\treturn exec.Command("sh", "-c", "echo "+target).CombinedOutput()\n}\n\n'
            "func Open(base, name string) (*os.File, error) {\n"
            "\treturn os.Open(filepath.Join(base, name))\n}\n",
            encoding="utf-8",
        )
        (enterprise / "cmd/server/main.go").write_text(
            'package main\n\nimport (\n\t"net/http"\n\t"example.com/stub"\n'
            '\t"enterprise-demo/internal/service"\n)\n\n'
            'func main() {\n\t_ = stub.Client{}\n\thttp.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {\n'
            '\t\tout, _ := service.Run(r.URL.Query().Get("q"))\n\t\t_, _ = w.Write(out)\n\t})\n'
            '\t_ = http.ListenAndServe(":8080", nil)\n}\n',
            encoding="utf-8",
        )

        spec_ent = SandboxSpec(
            task_id=f"v11c-gosec-ent-{uuid4().hex[:8]}",
            profile=SandboxProfile.JVM_GO,
            image="deepaudit/sandbox-jvm-go:latest",
        )
        async with PersistentSandbox(spec_ent, enterprise, client=client) as sandbox:
            runner = BaselineSastRunner(sandbox)
            t0 = time.monotonic()
            # Time gosec specifically (and full baseline with semgrep + gitleaks!)
            report = await runner.run(["go"])
            total_elapsed = time.monotonic() - t0
            assert report.errors == [], f"Enterprise Go baseline errors: {report.errors}"
            assert "gosec" in report.tools_executed
            assert "semgrep" in report.tools_executed
            gosec_rules = {s.rule_id for s in report.signals if s.tool_name == "gosec"}
            assert {"G204", "G304"} <= gosec_rules, gosec_rules
            assert total_elapsed < 25.0, (
                f"Full Go baseline (semgrep+gitleaks+gosec) took {total_elapsed:.2f}s"
            )
    finally:
        client.close()


async def test_live_docker_joern_backend_java_and_python_taint_in_deep_sandbox(tmp_path: Path):
    client = _require_docker_image("deepaudit/sandbox-deep:latest")
    try:
        # 1. Java SQLi fixture
        java_repo = tmp_path / "java-sqli"
        java_repo.mkdir()
        (java_repo / "UserController.java").write_text(JAVA_SQLI_FIXTURE, encoding="utf-8")

        spec_java = SandboxSpec(
            task_id=f"v11c-joern-java-{uuid4().hex[:8]}",
            profile=SandboxProfile.DEEP,
            image="deepaudit/sandbox-deep:latest",
        )
        async with PersistentSandbox(spec_java, java_repo, client=client) as sandbox:
            backend = JoernBackend()
            assert await backend.is_available(sandbox) is True
            version = await backend._detect_version(sandbox)
            assert version.startswith("4."), f"Unexpected Joern version: {version!r}"

            build_res = await backend.build(sandbox, ["java"], timeout=120.0)
            assert build_res.available is True
            assert build_res.built is True, f"Joern build failed: {build_res.errors}"
            assert build_res.errors == []

            taint_res = await backend.run_taint_analysis(sandbox, timeout=120.0)
            assert taint_res.available is True
            assert taint_res.built is True
            assert taint_res.errors == []
            assert taint_res.warnings == [], f"Unexpected Joern warnings: {taint_res.warnings}"
            assert any(
                flow.cwe_id == "CWE-89"
                and flow.source_symbol == "getParameter"
                and flow.sink_symbol == "executeQuery"
                for flow in taint_res.flows
            ), taint_res.flows
            assert any(
                sig.tool_name == "joern" and sig.cwe_id == "CWE-89" for sig in taint_res.signals
            )

            interactive_flows = await backend.query_flows(
                sandbox, "getParameter", "executeQuery", max_flows=5, timeout=90.0
            )
            assert interactive_flows, "Expected interactive Joern flow query to return path"

        # 2. Python CMDi fixture
        py_repo = tmp_path / "py-cmdi"
        py_repo.mkdir()
        (py_repo / "app.py").write_text(PYTHON_CMDI_FIXTURE, encoding="utf-8")

        spec_py = SandboxSpec(
            task_id=f"v11c-joern-py-{uuid4().hex[:8]}",
            profile=SandboxProfile.DEEP,
            image="deepaudit/sandbox-deep:latest",
        )
        async with PersistentSandbox(spec_py, py_repo, client=client) as sandbox:
            backend = JoernBackend()
            build_res = await backend.build(sandbox, ["python"], timeout=120.0)
            assert build_res.built is True, f"Python Joern build failed: {build_res.errors}"
            assert build_res.errors == []

            taint_res = await backend.run_taint_analysis(sandbox, timeout=120.0)
            assert taint_res.errors == []
            assert taint_res.warnings == []
            assert any(
                flow.cwe_id == "CWE-78"
                and flow.source_symbol == "input"
                and flow.sink_symbol == "system"
                for flow in taint_res.flows
            ), taint_res.flows
    finally:
        client.close()
