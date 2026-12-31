"""Tests for bottom-up Tarjan SCC inter-procedural taint analysis (v30)."""

from __future__ import annotations

import ast
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.services.audit_engine.call_chain_engine import CallSupergraph
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.interproc_taint import (
    FunctionTaintSummary,
    InterprocTaintChain,
    build_interprocedural_taint_report,
)


def _write(root: Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _build_report(
    tmp_path: Path,
    files: dict[str, str],
    *,
    max_hops: int = 8,
    max_chains: int = 80,
) -> dict[str, Any]:
    for rel, content in files.items():
        _write(tmp_path, rel, content)
    index = CodeIndex(tmp_path, db_path=tmp_path / ".code_index.db")
    index.build()
    try:
        graph = CallSupergraph.from_code_index(index)
    finally:
        index.close()
    return build_interprocedural_taint_report(
        tmp_path,
        graph,
        max_hops=max_hops,
        max_chains=max_chains,
    )


def _assert_report_schema(report: dict[str, Any]) -> None:
    assert set(report.keys()) == {"summary", "chains", "sanitized_paths"}
    summary = report["summary"]
    assert set(summary.keys()) == {
        "functions_summarized",
        "scc_count",
        "unsanitized_chains",
        "sanitized_paths",
        "languages",
    }
    assert summary["unsanitized_chains"] == len(report["chains"])
    assert summary["sanitized_paths"] == len(report["sanitized_paths"])
    for item in (*report["chains"], *report["sanitized_paths"]):
        assert set(item.keys()) == {
            "chain_id",
            "source_symbol_id",
            "sink_symbol_id",
            "sink_kind",
            "severity",
            "file_path",
            "line",
            "hops",
            "sanitized",
            "sanitizer_notes",
            "confidence",
            "access_path",
            "dispatch_hops",
            "closure_hops",
            "step_locations",
        }
        assert not str(item["file_path"]).startswith("/")
        assert "\\" not in str(item["file_path"])
        assert ".." not in str(item["file_path"]).split("/")


def test_python_six_hop_unsanitized_chain(tmp_path: Path) -> None:
    files = {
        "app/routes.py": """
from app.services import step1

def handle_request(user_cmd: str):
    return step1(user_cmd)
""",
        "app/services.py": """
from app.workers import step3

def step1(cmd: str):
    prepared = cmd.strip()
    return step2(prepared)

def step2(cmd: str):
    return step3(cmd)
""",
        "app/workers.py": """
from app.executors import step5

def step3(cmd: str):
    return step4(cmd)

def step4(cmd: str):
    return step5(cmd)
""",
        "app/executors.py": """
import subprocess

def step5(cmd: str):
    return execute_shell(cmd)

def execute_shell(cmd: str):
    return subprocess.run(cmd, shell=True)
""",
    }
    report = _build_report(tmp_path, files)
    _assert_report_schema(report)
    assert "python" in report["summary"]["languages"]
    assert report["summary"]["functions_summarized"] >= 7
    assert report["chains"]
    top = next(c for c in report["chains"] if c["sink_kind"] == "cmd_exec")
    assert top["sanitized"] is False
    assert len(top["hops"]) == 7  # handle_request -> step1..step5 -> execute_shell
    assert [h["name"] for h in top["hops"]] == [
        "handle_request",
        "step1",
        "step2",
        "step3",
        "step4",
        "step5",
        "execute_shell",
    ]
    assert top["file_path"] == "app/executors.py"
    assert not report["sanitized_paths"]


def test_java_five_hop_unsanitized_chain(tmp_path: Path) -> None:
    files = {
        "src/UserController.java": """
public class UserController {
    private final UserService service = new UserService();
    public String searchHandler(String q) {
        return service.step1(q);
    }
}
""",
        "src/UserService.java": """
public class UserService {
    private final UserRepo repo = new UserRepo();
    public String step1(String q) {
        return step2(q);
    }
    public String step2(String q) {
        return repo.step3(q);
    }
}
""",
        "src/UserRepo.java": """
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

public class UserRepo {
    public String step3(String rel) throws IOException {
        return readTarget(rel);
    }
    public String readTarget(String rel) throws IOException {
        return Files.readString(Path.of("/data/" + rel));
    }
}
""",
    }
    report = _build_report(tmp_path, files)
    _assert_report_schema(report)
    assert "java" in report["summary"]["languages"]
    matches = [c for c in report["chains"] if c["sink_kind"] == "path_io"]
    assert matches
    chain = matches[0]
    assert len(chain["hops"]) == 5
    assert [h["name"] for h in chain["hops"]] == [
        "searchHandler",
        "step1",
        "step2",
        "step3",
        "readTarget",
    ]


def test_go_five_hop_unsanitized_chain(tmp_path: Path) -> None:
    files = {
        "go.mod": "module example.com/demo\n\ngo 1.22\n",
        "handler.go": """package demo

func HandleCmd(raw string) string {
    return step1(raw)
}

func step1(a string) string {
    return step2(a)
}

func step2(b string) string {
    return step3(b)
}

func step3(c string) string {
    return runShell(c)
}

func runShell(cmd string) string {
    out, _ := exec.Command("sh", "-c", cmd).Output()
    return string(out)
}
""",
    }
    report = _build_report(tmp_path, files)
    _assert_report_schema(report)
    assert "go" in report["summary"]["languages"]
    matches = [c for c in report["chains"] if c["sink_kind"] == "cmd_exec"]
    assert matches
    chain = matches[0]
    assert len(chain["hops"]) == 5
    assert [h["name"] for h in chain["hops"]] == [
        "HandleCmd",
        "step1",
        "step2",
        "step3",
        "runShell",
    ]


def test_typescript_five_hop_unsanitized_chain(tmp_path: Path) -> None:
    files = {
        "src/sink.ts": """
import { exec } from "child_process";

export function runCommand(cmd: string): void {
    exec(cmd);
}

export function step3(input: string): void {
    runCommand(input);
}
""",
        "src/service.ts": """
import { step3 } from "./sink";

export function step1(val: string): void {
    step2(val);
}

export function step2(val: string): void {
    step3(val);
}
""",
        "src/handler.ts": """
import { step1 } from "./service";

export function entryHandler(payload: string): void {
    step1(payload);
}
""",
    }
    report = _build_report(tmp_path, files)
    _assert_report_schema(report)
    assert "typescript" in report["summary"]["languages"]
    matches = [c for c in report["chains"] if c["sink_kind"] == "cmd_exec"]
    assert matches
    chain = matches[0]
    assert len(chain["hops"]) == 5
    assert [h["name"] for h in chain["hops"]] == [
        "entryHandler",
        "step1",
        "step2",
        "step3",
        "runCommand",
    ]


def test_php_five_hop_unsanitized_chain(tmp_path: Path) -> None:
    files = {
        "src/pipeline.php": """<?php
function handleEntry($input) {
    return step1($input);
}

function step1($v) {
    return step2($v);
}

function step2($v) {
    return step3($v);
}

function step3($v) {
    return runShell($v);
}

function runShell($cmd) {
    return shell_exec("ls " . $cmd);
}
""",
    }
    report = _build_report(tmp_path, files)
    _assert_report_schema(report)
    assert "php" in report["summary"]["languages"]
    matches = [c for c in report["chains"] if c["sink_kind"] == "cmd_exec"]
    assert matches
    chain = matches[0]
    assert len(chain["hops"]) == 5
    assert [h["name"] for h in chain["hops"]] == [
        "handleEntry",
        "step1",
        "step2",
        "step3",
        "runShell",
    ]


def test_rust_five_hop_unsanitized_chain(tmp_path: Path) -> None:
    files = {
        "src/main.rs": """
use std::process::Command;

pub fn handle_req(cmd: String) {
    step1(cmd);
}

fn step1(v: String) {
    step2(v);
}

fn step2(v: String) {
    step3(v);
}

fn step3(v: String) {
    run_shell(v);
}

fn run_shell(cmd: String) {
    let _ = Command::new("sh").arg("-c").arg(cmd).output();
}
""",
    }
    report = _build_report(tmp_path, files)
    _assert_report_schema(report)
    assert "rust" in report["summary"]["languages"]
    matches = [c for c in report["chains"] if c["sink_kind"] == "cmd_exec"]
    assert matches
    chain = matches[0]
    assert len(chain["hops"]) == 5
    assert [h["name"] for h in chain["hops"]] == [
        "handle_req",
        "step1",
        "step2",
        "step3",
        "run_shell",
    ]


def test_csharp_and_c_smoke_chains(tmp_path: Path) -> None:
    cs_dir = tmp_path / "cs_repo"
    cs_report = _build_report(
        cs_dir,
        {
            "Service.cs": """
using System.IO;
public class FileController {
    public string ReadHandler(string path) {
        return Step1(path);
    }
    public string Step1(string path) {
        return Step2(path);
    }
    public string Step2(string path) {
        return File.ReadAllText(path);
    }
}
""",
        },
    )
    _assert_report_schema(cs_report)
    assert "csharp" in cs_report["summary"]["languages"]
    assert any(c["sink_kind"] == "path_io" and len(c["hops"]) == 3 for c in cs_report["chains"])

    c_dir = tmp_path / "c_repo"
    c_report = _build_report(
        c_dir,
        {
            "cmd.c": """
#include <stdlib.h>

void exec_sink(const char *cmd) {
    system(cmd);
}

void step1(const char *arg) {
    exec_sink(arg);
}

void entry_handler(const char *user_cmd) {
    step1(user_cmd);
}
""",
        },
    )
    _assert_report_schema(c_report)
    assert "c" in c_report["summary"]["languages"]
    assert any(c["sink_kind"] == "cmd_exec" and len(c["hops"]) == 3 for c in c_report["chains"])


def test_recursive_scc_cycle_converges_and_emits_chain(tmp_path: Path, monkeypatch) -> None:
    files = {
        "cycle.py": """
import os

def alpha(cmd: str, depth: int):
    if depth > 0:
        return beta(cmd, depth - 1)
    return sink_cmd(cmd)

def beta(cmd: str, depth: int):
    if depth > 0:
        return alpha(cmd, depth - 1)
    return sink_cmd(cmd)

def sink_cmd(cmd: str):
    os.system(cmd)
""",
    }
    for rel, content in files.items():
        _write(tmp_path, rel, content)
    index = CodeIndex(tmp_path, db_path=tmp_path / ".code_index.db")
    index.build()
    try:
        graph = CallSupergraph.from_code_index(index)
    finally:
        index.close()

    from app.services.audit_engine import interproc_taint as mod

    call_counts: dict[str, int] = {}
    orig_summarize = mod._summarize_function

    def counting_summarize(*args: Any, **kwargs: Any) -> Any:
        sid = kwargs["sym_id"]
        call_counts[sid] = call_counts.get(sid, 0) + 1
        return orig_summarize(*args, **kwargs)

    monkeypatch.setattr(mod, "_summarize_function", counting_summarize)

    report = build_interprocedural_taint_report(tmp_path, graph)
    _assert_report_schema(report)
    assert call_counts
    # Bounded 2-pass fixed point: no symbol is summarized more than twice.
    assert max(call_counts.values()) <= 2
    assert any(c["sink_kind"] == "cmd_exec" and not c["sanitized"] for c in report["chains"])
    # alpha and beta form a single SCC; sink_cmd forms another SCC.
    assert report["summary"]["scc_count"] == 2


def test_strong_sanitizers_route_to_sanitized_paths_only(tmp_path: Path) -> None:
    files = {
        "sanitized.py": """
import os
import shlex
from pathlib import Path

ALLOWED_TARGETS = {"alpha", "beta"}
BASE_DIR = Path("/srv/files").resolve()

def entry_shlex(cmd: str):
    return run_shlex(shlex.quote(cmd))

def run_shlex(arg: str):
    os.system("echo " + arg)

def entry_path(rel: str):
    return read_contained(rel)

def read_contained(rel: str):
    target = (BASE_DIR / rel).resolve()
    if not target.is_relative_to(BASE_DIR):
        raise ValueError("outside base")
    return open(target).read()

def entry_sql(conn, user_id: str):
    return fetch_user(conn, user_id)

def fetch_user(conn, user_id: str):
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,))

def entry_allow(mode: str):
    if mode not in ALLOWED_TARGETS:
        raise ValueError("bad mode")
    return run_mode(mode)

def run_mode(mode: str):
    os.system("run " + mode)

def clean_helper(cmd: str):
    return shlex.quote(cmd)

def entry_helper_san(cmd: str):
    safe = clean_helper(cmd)
    return run_shlex(safe)
""",
    }
    report = _build_report(tmp_path, files)
    _assert_report_schema(report)
    assert report["chains"] == []
    san_paths = report["sanitized_paths"]
    assert len(san_paths) >= 4
    kinds = {p["sink_kind"] for p in san_paths}
    assert {"cmd_exec", "path_io", "sql_exec"}.issubset(kinds)
    for path in san_paths:
        assert path["sanitized"] is True
        assert path["sanitizer_notes"]
    all_notes = {n for p in san_paths for n in p["sanitizer_notes"]}
    assert "shlex.quote" in all_notes
    assert "commonpath/is_relative_to" in all_notes
    assert "parameterized_sql" in all_notes
    assert "allowlist" in all_notes


def test_weak_sanitizer_and_wrong_domain_sanitizer_stay_in_chains(tmp_path: Path) -> None:
    files = {
        "weak.py": """
import html
import os

def entry_dotdot_replace(rel: str):
    cleaned = rel.replace("../", "")
    return read_file(cleaned)

def read_file(path: str):
    return open("/data/" + path).read()

def entry_prefix_no_sep(rel: str):
    target = "/data/" + rel
    if not target.startswith("/data"):
        raise ValueError("bad")
    return read_file(target)

def entry_wrong_domain(cmd: str):
    escaped = html.escape(cmd)
    return run_cmd(escaped)

def run_cmd(cmd: str):
    os.system("echo " + cmd)
""",
    }
    report = _build_report(tmp_path, files)
    _assert_report_schema(report)
    assert report["sanitized_paths"] == []
    assert len(report["chains"]) == 3
    by_source = {
        c["hops"][0]["name"]: c for c in report["chains"]
    }
    assert set(by_source.keys()) == {
        "entry_dotdot_replace",
        "entry_prefix_no_sep",
        "entry_wrong_domain",
    }
    assert any("weak_bypassable" in n for n in by_source["entry_dotdot_replace"]["sanitizer_notes"])
    assert any("weak_bypassable" in n for n in by_source["entry_prefix_no_sep"]["sanitizer_notes"])


def test_host_path_scrubbing_secret_redaction_and_caps(tmp_path: Path) -> None:
    host_str = str(tmp_path.resolve())
    secret_key = "sk-test-1234567890abcdefghijklmnop"
    secret_pw = "SuperSecretPass!987"
    files = {
        "app/secrets.py": f"""
import os

def handle_a(cmd: str):
    token = "{secret_key}"  # {host_str}/app/secrets.py
    return sink_a(cmd)

def sink_a(cmd: str):
    password = "{secret_pw}"
    os.system(cmd + " " + password)

def handle_b(cmd: str):
    return mid_b1(cmd)

def mid_b1(cmd: str):
    return mid_b2(cmd)

def mid_b2(cmd: str):
    return sink_b(cmd)

def sink_b(cmd: str):
    os.system(cmd)
""",
    }
    full = _build_report(tmp_path, files, max_hops=8, max_chains=80)
    _assert_report_schema(full)
    dumped = json.dumps(full)
    assert host_str not in dumped
    assert str(tmp_path) not in dumped
    assert secret_key not in dumped
    assert secret_pw not in dumped

    # max_hops cap excludes 3-edge handle_b -> mid_b1 -> mid_b2 -> sink_b
    hop_capped = _build_report(tmp_path, files, max_hops=1, max_chains=80)
    _assert_report_schema(hop_capped)
    assert all(len(c["hops"]) - 1 <= 1 for c in hop_capped["chains"])
    assert any(c["hops"][0]["name"] == "handle_a" for c in hop_capped["chains"])
    assert not any(c["hops"][0]["name"] == "handle_b" for c in hop_capped["chains"])

    # max_chains cap strictly bounds emitted chains
    chain_capped = _build_report(tmp_path, files, max_hops=8, max_chains=1)
    _assert_report_schema(chain_capped)
    assert len(chain_capped["chains"]) == 1

    # Determinism: identical reports across repeated runs
    second = _build_report(tmp_path, files, max_hops=8, max_chains=80)
    assert full == second


def test_self_loop_scc_and_dataclass_exports(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "rec.py",
        """
import os

def rec(cmd: str, n: int):
    if n > 0:
        return rec(cmd, n - 1)
    os.system(cmd)
""",
    )

    @dataclass
    class _Sym:
        symbol_id: str
        file_path: str
        name: str
        qualified_name: str
        kind: str
        parent_name: str | None
        signature: str
        line_start: int
        line_end: int
        language: str
        is_entrypoint: bool = True

    @dataclass
    class _Edge:
        src_id: str
        dst_id: str
        edge_kind: str = "direct"
        line: int = 6
        confidence: float = 1.0

    @dataclass
    class _Graph:
        symbols: dict[str, Any] = field(default_factory=dict)
        out_edges: dict[str, list[Any]] = field(default_factory=dict)
        in_edges: dict[str, list[Any]] = field(default_factory=dict)
        entrypoints: list[str] = field(default_factory=list)

    sym = _Sym(
        symbol_id="s1",
        file_path="rec.py",
        name="rec",
        qualified_name="rec",
        kind="function",
        parent_name=None,
        signature="def rec(cmd: str, n: int)",
        line_start=4,
        line_end=7,
        language="python",
    )
    edge = _Edge(src_id="s1", dst_id="s1")
    graph = _Graph(
        symbols={"s1": sym},
        out_edges={"s1": [edge]},
        in_edges={"s1": [edge]},
        entrypoints=["s1"],
    )
    report = build_interprocedural_taint_report(tmp_path, graph)
    _assert_report_schema(report)
    assert report["summary"]["scc_count"] == 1
    assert report["summary"]["functions_summarized"] == 1
    assert len(report["chains"]) == 1
    assert report["chains"][0]["sink_kind"] == "cmd_exec"

    fn_sum = FunctionTaintSummary(
        symbol_id="s1",
        file_path="rec.py",
        name="rec",
        param_names=["cmd", "n"],
        param_to_return={0},
        param_to_sinks={0: [{"sink_kind": "cmd_exec", "line": 7, "sanitized": False}]},
        param_to_callee_args=[(0, "s1", 0)],
        sanitized_params=set(),
        strong_guards=[],
    )
    assert fn_sum.to_dict()["param_to_return"] == [0]
    assert fn_sum.to_dict()["param_to_callee_args"] == [[0, "s1", 0]]

    chain = InterprocTaintChain(
        chain_id="ipt-abc",
        source_symbol_id="s1",
        sink_symbol_id="s1",
        sink_kind="cmd_exec",
        severity="critical",
        file_path="rec.py",
        line=7,
        hops=[],
        sanitized=False,
        sanitizer_notes=[],
        confidence=0.95,
    )
    assert chain.to_dict()["chain_id"] == "ipt-abc"


def test_interproc_taint_has_no_agents_imports() -> None:
    module_path = Path(__file__).resolve().parents[1] / "app/services/audit_engine/interproc_taint.py"
    tree = ast.parse(module_path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            assert "agents" not in node.module.split(".")
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert "agents" not in alias.name.split(".")
