"""Tests for ShadowLens v31.0 field-sensitive, virtual dispatch/DI, and closure taint engine v2."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from app.services.audit_engine.call_chain_engine import CallSupergraph
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.interproc_dispatch import (
    access_paths_match,
    canonicalize_access_path,
)
from app.services.audit_engine.interproc_taint import (
    FunctionTaintSummary,
    InterprocTaintChain,
    build_interprocedural_taint_report,
)
from app.services.audit_engine.taint_flow_multilang import analyze_function_taint


def _write(root: Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _build_report(tmp_path: Path, files: dict[str, str]) -> dict[str, Any]:
    for rel, content in files.items():
        _write(tmp_path, rel, content)
    index = CodeIndex(tmp_path, db_path=tmp_path / ".code_index.db")
    index.build()
    try:
        graph = CallSupergraph.from_code_index(index)
    finally:
        index.close()
    return build_interprocedural_taint_report(tmp_path, graph)


def test_access_path_canonicalization_and_sibling_isolation() -> None:
    assert canonicalize_access_path("dto.user.bio") == "dto.user.bio"
    assert canonicalize_access_path('req["body"]["cmd"]') == "req.body.cmd"
    assert canonicalize_access_path("ctx.Query('q')") == "ctx.q"
    assert canonicalize_access_path("user.getName()") == "user.name"
    assert canonicalize_access_path("dto.getUser().getBio()") == "dto.user.bio"

    assert access_paths_match("dto.raw", "dto.raw") is True
    assert access_paths_match("dto.raw", "dto.raw.nested") is True
    assert access_paths_match("dto.raw.nested", "dto.raw") is True
    assert access_paths_match("dto.raw", "dto.safe") is False
    assert access_paths_match("dto.raw", "dto.raw_id") is False
    assert access_paths_match("dto.user.cmd", "dto.user.safe") is False
    assert access_paths_match("dto.raw", "dto.raw.nested", allow_prefix=False) is False


def test_field_sensitive_positive_and_sibling_negative_control(tmp_path: Path) -> None:
    pos_dir = tmp_path / "pos"
    pos_report = _build_report(
        pos_dir,
        {
            "flow.py": """
import subprocess

def handle(req):
    dto = {}
    dto["raw"] = req.raw
    dto["safe"] = "constant"
    return forward(dto)

def forward(d):
    return subprocess.run(d["raw"], shell=True)
""",
        },
    )
    assert pos_report["chains"], f"expected field-sensitive chain, got {pos_report}"
    chain = pos_report["chains"][0]
    assert chain["sink_kind"] == "cmd_exec"
    assert chain["sanitized"] is False
    assert chain["access_path"] is not None
    assert "raw" in chain["access_path"]

    nested_dir = tmp_path / "nested"
    nested_report = _build_report(
        nested_dir,
        {
            "nested.py": """
import subprocess

def entry(dto):
    return run_nested(dto)

def run_nested(d):
    return subprocess.run(d.user.cmd, shell=True)
""",
        },
    )
    assert nested_report["chains"]
    nchain = nested_report["chains"][0]
    assert nchain["sink_kind"] == "cmd_exec"
    assert nchain["access_path"] == "dto.user.cmd"

    # Negative control: dto.raw is tainted, sink reads sibling dto.safe -> 0 chains.
    neg_dir = tmp_path / "neg"
    neg_report = _build_report(
        neg_dir,
        {
            "neg.py": """
import subprocess

def handle(raw_cmd: str):
    dto = {"raw": raw_cmd, "safe": "echo ok"}
    return forward(dto)

def forward(d):
    return subprocess.run(d["safe"], shell=True)
""",
        },
    )
    assert neg_report["chains"] == [], f"sibling field leak: {neg_report['chains']}"

    # Negative control (attr overwrite): dto.safe explicitly set to constant shadows dto param taint.
    neg_attr_dir = tmp_path / "neg_attr"
    neg_attr_report = _build_report(
        neg_attr_dir,
        {
            "neg_attr.py": """
import subprocess

def handle(dto):
    dto.safe = "echo ok"
    return forward(dto)

def forward(d):
    return subprocess.run(d.safe, shell=True)
""",
        },
    )
    assert neg_attr_report["chains"] == [], f"cleaned field leak: {neg_attr_report['chains']}"

    # Intra-procedural taint_flow_multilang sibling isolation check.
    ml_neg = analyze_function_taint(
        "python",
        """
import os
def handle(raw_cmd):
    dto = {"raw": raw_cmd, "safe": "ok"}
    os.system(dto["safe"])
""",
        ["raw_cmd"],
    )
    assert ml_neg.tainted_params_to_sink == {}

    ml_pos = analyze_function_taint(
        "python",
        """
import os
def handle(raw_cmd):
    dto = {"raw": raw_cmd, "safe": "ok"}
    os.system(dto["raw"])
""",
        ["raw_cmd"],
    )
    assert "raw_cmd" in ml_pos.tainted_params_to_sink


def test_virtual_dispatch_java_spring_service(tmp_path: Path) -> None:
    report = _build_report(
        tmp_path,
        {
            "src/Executor.java": """
public interface Executor {
    String run(String cmd);
}
""",
            "src/ShellExecutor.java": """
import org.springframework.stereotype.Service;

@Service
public class ShellExecutor implements Executor {
    public String run(String cmd) {
        try {
            Runtime.getRuntime().exec(cmd);
        } catch (Exception e) {}
        return "ok";
    }
}
""",
            "src/CmdController.java": """
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class CmdController {
    @Autowired
    private Executor executor;

    public String handle(String cmd) {
        return executor.run(cmd);
    }
}
""",
        },
    )
    matches = [c for c in report["chains"] if c["sink_kind"] == "cmd_exec"]
    assert matches, f"expected Java Spring DI chain, got {report}"
    chain = matches[0]
    assert chain["dispatch_hops"]
    assert any(h["edge_kind"] == "di_injection" and h["framework"] == "spring" for h in chain["dispatch_hops"])
    assert any(s["role"] == "sink" and s["dispatch_kind"] == "di_injection" for s in chain["step_locations"])


def test_virtual_dispatch_go_structural_interface(tmp_path: Path) -> None:
    report = _build_report(
        tmp_path,
        {
            "go.mod": "module example.com/dispatch\n\ngo 1.22\n",
            "runner.go": """package dispatch

import "os/exec"

type Runner interface {
    Run(cmd string) error
}

type ShellRunner struct{}

func (s *ShellRunner) Run(cmd string) error {
    return exec.Command("sh", "-c", cmd).Run()
}

func Handle(r Runner, cmd string) error {
    return r.Run(cmd)
}
""",
        },
    )
    matches = [c for c in report["chains"] if c["sink_kind"] == "cmd_exec"]
    assert matches, f"expected Go structural interface chain, got {report}"
    chain = matches[0]
    assert chain["dispatch_hops"]
    assert any(h["edge_kind"] == "virtual_dispatch" and h["impl_name"] == "ShellRunner" for h in chain["dispatch_hops"])


def test_virtual_dispatch_ts_nestjs_injectable(tmp_path: Path) -> None:
    report = _build_report(
        tmp_path,
        {
            "src/runner.ts": """
import { exec } from "child_process";

export interface CommandRunner {
    execute(cmd: string): void;
}

@Injectable()
export class ShellRunner implements CommandRunner {
    execute(cmd: string): void {
        exec(cmd);
    }
}
""",
            "src/app.controller.ts": """
import { CommandRunner } from "./runner";

export class AppController {
    constructor(private readonly runner: CommandRunner) {}

    handle(cmd: string): void {
        this.runner.execute(cmd);
    }
}
""",
        },
    )
    matches = [c for c in report["chains"] if c["sink_kind"] == "cmd_exec"]
    assert matches, f"expected TS NestJS DI chain, got {report}"
    chain = matches[0]
    assert chain["dispatch_hops"]
    assert any(h["edge_kind"] == "di_injection" and h["framework"] == "nestjs" for h in chain["dispatch_hops"])


def test_di_python_fastapi_depends(tmp_path: Path) -> None:
    report = _build_report(
        tmp_path,
        {
            "app.py": """
import subprocess
from fastapi import Depends

class CmdService:
    def run(self, cmd: str):
        return subprocess.run(cmd, shell=True)

def get_cmd_service() -> CmdService:
    return CmdService()

def exec_endpoint(cmd: str, svc: CmdService = Depends(get_cmd_service)):
    return svc.run(cmd)
""",
        },
    )
    matches = [
        c for c in report["chains"]
        if c["sink_kind"] == "cmd_exec" and c["hops"][0]["name"] == "exec_endpoint"
    ]
    assert matches, f"expected FastAPI Depends chain, got {report}"
    chain = matches[0]
    assert chain["dispatch_hops"]
    assert any(h["edge_kind"] == "di_injection" and h["framework"] == "fastapi" for h in chain["dispatch_hops"])


def test_di_csharp_add_scoped(tmp_path: Path) -> None:
    report = _build_report(
        tmp_path,
        {
            "Program.cs": """
using System.IO;

public interface IFileReader {
    string Read(string path);
}

public class DiskFileReader : IFileReader {
    public string Read(string path) {
        return File.ReadAllText(path);
    }
}

public class Startup {
    public void Configure(IServiceCollection services) {
        services.AddScoped<IFileReader, DiskFileReader>();
    }
}

public class FilesController {
    private readonly IFileReader _reader;
    public FilesController(IFileReader reader) {
        _reader = reader;
    }
    public string Get(string path) {
        return _reader.Read(path);
    }
}
""",
        },
    )
    matches = [
        c for c in report["chains"]
        if c["sink_kind"] == "path_io" and c["hops"][0]["name"] == "Get"
    ]
    assert matches, f"expected C# AddScoped DI chain, got {report}"
    chain = matches[0]
    assert chain["dispatch_hops"]
    assert any(h["edge_kind"] == "di_injection" and h["framework"] == "dotnet_di" for h in chain["dispatch_hops"])


def test_closure_and_async_flows_multilang(tmp_path: Path) -> None:
    py_report = _build_report(
        tmp_path / "py",
        {
            "closures.py": """
import subprocess

def run_sink(cmd: str):
    return subprocess.run(cmd, shell=True)

def via_lambda(cmd: str):
    fn = lambda c: run_sink(c)
    return fn(cmd)

def via_nested(cmd: str):
    def inner():
        return run_sink(cmd)
    return inner()
""",
        },
    )
    py_by_src = {c["hops"][0]["name"]: c for c in py_report["chains"] if c["sink_kind"] == "cmd_exec"}
    assert "via_lambda" in py_by_src
    assert any(ch["kind"] == "py_lambda" for ch in py_by_src["via_lambda"]["closure_hops"])
    assert "via_nested" in py_by_src
    assert any(ch["kind"] == "py_nested_def" for ch in py_by_src["via_nested"]["closure_hops"])

    js_report = _build_report(
        tmp_path / "js",
        {
            "async.ts": """
import { exec } from "child_process";

export function runSink(cmd: string): void {
    exec(cmd);
}

export async function viaPromise(cmd: string): Promise<void> {
    await Promise.resolve(cmd).then((val) => {
        runSink(val);
    });
}
""",
        },
    )
    js_matches = [
        c for c in js_report["chains"]
        if c["sink_kind"] == "cmd_exec" and c["hops"][0]["name"] == "viaPromise"
    ]
    assert js_matches, f"expected JS promise/.then/await chain, got {js_report}"
    js_kinds = {ch["kind"] for ch in js_matches[0]["closure_hops"]}
    assert "promise_then" in js_kinds or "await" in js_kinds

    go_report = _build_report(
        tmp_path / "go",
        {
            "go.mod": "module example.com/asyncgo\n\ngo 1.22\n",
            "worker.go": """package asyncgo

import "os/exec"

func runSink(cmd string) {
    _ = exec.Command("sh", "-c", cmd).Run()
}

func HandleAsync(cmd string) {
    go func(c string) {
        runSink(c)
    }(cmd)
}
""",
        },
    )
    go_matches = [
        c for c in go_report["chains"]
        if c["sink_kind"] == "cmd_exec" and c["hops"][0]["name"] == "HandleAsync"
    ]
    assert go_matches, f"expected Go goroutine chain, got {go_report}"
    go_kinds = {ch["kind"] for ch in go_matches[0]["closure_hops"]}
    assert "go_goroutine" in go_kinds or "go_func_literal" in go_kinds

    java_report = _build_report(
        tmp_path / "java",
        {
            "AsyncRunner.java": """
import java.util.concurrent.CompletableFuture;

public class AsyncRunner {
    public void runSink(String cmd) {
        try {
            Runtime.getRuntime().exec(cmd);
        } catch (Exception e) {}
    }

    public void handleAsync(String cmd) {
        CompletableFuture.runAsync(() -> runSink(cmd));
    }
}
""",
        },
    )
    java_matches = [
        c for c in java_report["chains"]
        if c["sink_kind"] == "cmd_exec" and c["hops"][0]["name"] == "handleAsync"
    ]
    assert java_matches, f"expected Java lambda chain, got {java_report}"
    assert any(ch["kind"] == "java_lambda" for ch in java_matches[0]["closure_hops"])

    rust_report = _build_report(
        tmp_path / "rust",
        {
            "main.rs": """
use std::process::Command;

fn run_sink(cmd: String) {
    let _ = Command::new("sh").arg("-c").arg(cmd).output();
}

pub fn handle_closure(cmd: String) {
    let f = |c: String| {
        run_sink(c);
    };
    f(cmd);
}
""",
        },
    )
    rust_matches = [
        c for c in rust_report["chains"]
        if c["sink_kind"] == "cmd_exec" and c["hops"][0]["name"] == "handle_closure"
    ]
    assert rust_matches, f"expected Rust closure chain, got {rust_report}"
    assert any(ch["kind"] == "rust_closure" for ch in rust_matches[0]["closure_hops"])


def test_step_locations_completeness(tmp_path: Path) -> None:
    report = _build_report(
        tmp_path,
        {
            "app.py": """
import subprocess

def entry(req):
    return middle(req)

def middle(req):
    return execute(req)

def execute(req):
    return subprocess.run(req.cmd, shell=True)
""",
        },
    )
    matches = [c for c in report["chains"] if c["sink_kind"] == "cmd_exec"]
    assert matches
    chain = matches[0]
    steps = chain["step_locations"]
    assert [s["role"] for s in steps] == ["source", "propagator", "sink"]
    assert [s["symbol"] for s in steps] == ["entry", "middle", "execute"]
    required_keys = {"file", "line", "symbol", "role", "access_path", "dispatch_kind", "snippet"}
    for step in steps:
        assert required_keys.issubset(step.keys())
        assert step["file"] == "app.py"
        assert isinstance(step["line"], int) and step["line"] >= 1
    assert steps[-1]["access_path"] == "req.cmd"


def test_sanitized_dispatch_impl_negative_control(tmp_path: Path) -> None:
    report = _build_report(
        tmp_path,
        {
            "app.py": """
import shlex
import subprocess
from fastapi import Depends

class SafeCmdService:
    def run(self, cmd: str):
        safe = shlex.quote(cmd)
        return subprocess.run("echo " + safe, shell=True)

def get_safe_service() -> SafeCmdService:
    return SafeCmdService()

def safe_endpoint(cmd: str, svc: SafeCmdService = Depends(get_safe_service)):
    return svc.run(cmd)
""",
        },
    )
    assert report["chains"] == [], f"sanitized DI impl leaked unsanitized chain: {report['chains']}"
    assert any(
        p["sanitized"] is True and p["sink_kind"] == "cmd_exec"
        for p in report["sanitized_paths"]
    )


def test_v31_dataclass_defaults_and_no_agents_imports() -> None:
    s = FunctionTaintSummary(
        symbol_id="s1",
        file_path="a.py",
        name="f",
        param_names=["x"],
        field_param_to_sinks={(0, "raw"): [{"sink_kind": "cmd_exec", "line": 2, "sanitized": False}]},
        field_param_to_return={(0, "raw"): {"out"}},
        closure_captures=[{"kind": "py_lambda", "file": "a.py", "line": 2}],
        dispatch_edges=[{"edge_kind": "di_injection"}],
    )
    sd = s.to_dict()
    assert sd["field_param_to_sinks"]["0:raw"][0]["sink_kind"] == "cmd_exec"
    assert sd["field_param_to_return"]["0:raw"] == ["out"]
    assert sd["closure_captures"] == [{"kind": "py_lambda", "file": "a.py", "line": 2}]
    assert sd["dispatch_edges"] == [{"edge_kind": "di_injection"}]

    c = InterprocTaintChain(
        chain_id="ipt-1",
        source_symbol_id="s1",
        sink_symbol_id="s2",
        sink_kind="cmd_exec",
        severity="critical",
        file_path="a.py",
        line=5,
        hops=[],
        sanitized=False,
        sanitizer_notes=[],
        confidence=0.9,
    )
    cd = c.to_dict()
    assert cd["access_path"] is None
    assert cd["dispatch_hops"] == []
    assert cd["closure_hops"] == []
    assert cd["step_locations"] == []

    for mod_name in ("interproc_dispatch.py", "interproc_taint.py", "taint_flow_multilang.py"):
        mod_path = Path(__file__).resolve().parents[1] / "app/services/audit_engine" / mod_name
        tree = ast.parse(mod_path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                assert "agents" not in node.module.split(".")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "agents" not in alias.name.split(".")
