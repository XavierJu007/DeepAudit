"""Regression tests for ShadowLens v33.0 Wave 2 static & reasoning engine fixes."""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from app.models.agent_task import AgentTask
from app.services.audit_engine import (
    attack_chain_composer,
    business_logic_analyzer,
    call_chain_engine,
    copilot_service,
    interproc_taint,
    sanitizer_bypass_prover,
    second_order_bridge,
    taint_flow_multilang,
    variant_sweeper,
)
from app.services.audit_engine.call_chain.models import (
    CompositionalSummaryRecord,
    SupergraphEdge,
    TracedCallChain,
    _SymbolNode,
)
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.sast.normalizer import normalize_report
from app.services.audit_engine.vuln_db import (
    OfflineVulnDbStore,
    compare_versions,
    is_version_affected,
)


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# w1-eng-7: Inter-procedural taint, closures, early-return guards, normpath
# ---------------------------------------------------------------------------


def test_w1_eng_7_php_implicit_input_no_typeerror(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "ctrl.php",
        """<?php
function run($req) {
    $cmd = $req->input('cmd');
    system($cmd);
}
function run_helper() {
    $c = input('c');
    system($c);
}
""",
    )
    idx = CodeIndex(tmp_path)
    idx.build()
    try:
        sg = call_chain_engine.CallSupergraph.from_code_index(idx)
    finally:
        idx.close()

    report = interproc_taint.build_interprocedural_taint_report(tmp_path, sg)
    assert report["chains"]
    assert any(c["sink_kind"] == "cmd_exec" for c in report["chains"])


@pytest.mark.parametrize("sanitized_first", [False, True])
def test_w1_eng_7_callee_edge_sanitizer_not_merged_with_unsanitized(
    tmp_path: Path, sanitized_first: bool
) -> None:
    calls = (
        "    helper(shlex.quote(x))\n    helper(x)\n"
        if sanitized_first
        else "    helper(x)\n    helper(shlex.quote(x))\n"
    )
    _write(
        tmp_path,
        "app.py",
        f"import os, shlex\n\ndef helper(arg):\n    os.system(arg)\n\ndef entry(x):\n{calls}",
    )
    idx = CodeIndex(tmp_path)
    idx.build()
    try:
        sg = call_chain_engine.CallSupergraph.from_code_index(idx)
    finally:
        idx.close()

    report = interproc_taint.build_interprocedural_taint_report(tmp_path, sg)
    unsan = [c for c in report["chains"] if c["sink_kind"] == "cmd_exec"]
    san = [c for c in report["sanitized_paths"] if c["sink_kind"] == "cmd_exec"]
    assert unsan, "Unsanitized callee call was masked by sanitized sibling call"
    assert san, "Sanitized callee call should still be recorded separately"
    expected_unsan_line = 8 if sanitized_first else 7
    expected_san_line = 7 if sanitized_first else 8
    assert unsan[0]["hops"][0]["call_line"] == expected_unsan_line
    assert san[0]["hops"][0]["call_line"] == expected_san_line


def test_w1_eng_7_closure_return_does_not_pollute_enclosing(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "closures.py",
        """import os

def outer_const(cmd):
    def inner(x):
        return x
    val = inner(cmd)
    return "constant"

def outer_passthrough(cmd):
    def inner(x):
        return x
    val = inner(cmd)
    return val

def caller(user_cmd):
    os.system(outer_const(user_cmd))
    os.system(outer_passthrough(user_cmd))
""",
    )
    idx = CodeIndex(tmp_path)
    idx.build()
    try:
        sg = call_chain_engine.CallSupergraph.from_code_index(idx)
    finally:
        idx.close()

    report = interproc_taint.build_interprocedural_taint_report(tmp_path, sg)
    sink_lines = {c["line"] for c in report["chains"] if c["sink_kind"] == "cmd_exec"}
    assert 16 not in sink_lines, "inner() return leaked into outer_const() return summary"
    assert 17 in sink_lines, "block-body inner() return should flow through outer_passthrough()"


def test_w1_eng_7_positive_early_return_guard_walks_conseq(tmp_path: Path) -> None:
    py_code = """import subprocess
ALLOWED_ACTIONS = {"status", "version"}

def handle(action, cmd):
    if action in ALLOWED_ACTIONS:
        return subprocess.run(cmd, shell=True)
    return "denied"

def handle_safe(action):
    if action not in ALLOWED_ACTIONS:
        return "denied"
    return subprocess.run(action, shell=True)
"""
    res = taint_flow_multilang.analyze_function_taint(
        "python",
        "def handle(action, cmd):\n    if action in ALLOWED_ACTIONS:\n        return subprocess.run(cmd, shell=True)\n    return 'denied'",
        ["action", "cmd"],
    )
    assert "cmd" in res.tainted_params_to_sink

    _write(tmp_path, "guard.py", py_code)
    idx = CodeIndex(tmp_path)
    idx.build()
    try:
        sg = call_chain_engine.CallSupergraph.from_code_index(idx)
    finally:
        idx.close()
    report = interproc_taint.build_interprocedural_taint_report(tmp_path, sg)
    unsan_lines = {c["line"] for c in report["chains"] if c["sink_kind"] == "cmd_exec"}
    assert 6 in unsan_lines
    assert 12 not in unsan_lines


def test_w1_eng_7_normpath_escape_detected_and_sound_guard_kept() -> None:
    vuln_snippet = """import os.path
def clean_path(s: str) -> str:
    if s.startswith("/") or "\\\\" in s or "%" in s or "\\x00" in s or ";" in s or "...." in s or "\\uff0e" in s:
        raise ValueError("bad")
    return os.path.normpath(os.path.join("/var/data", s))
"""
    vuln_proof = sanitizer_bypass_prover.prove_sanitizer_strength(
        vuln_snippet, sink_kind="path_traversal", lang="python"
    )
    assert vuln_proof.verdict == "bypassable"
    assert vuln_proof.surviving_payloads

    sound_snippet = """import os.path
def safe_path(s: str) -> str:
    if ".." in s or "\\\\" in s or "%" in s or "\\x00" in s or ";" in s or "\\uff0e" in s:
        raise ValueError("bad")
    joined = os.path.normpath(os.path.join("/var/data", s))
    if joined != "/var/data" and not joined.startswith("/var/data/"):
        raise ValueError("escape")
    return joined
"""
    sound_proof = sanitizer_bypass_prover.prove_sanitizer_strength(
        sound_snippet, sink_kind="path_traversal", lang="python"
    )
    assert sound_proof.verdict == "sound"


# ---------------------------------------------------------------------------
# w1-eng-8: C# interface, attack chain composer, Go/Rust cross-file, packet, 2nd-order
# ---------------------------------------------------------------------------


def test_w1_eng_8_csharp_interface_summary_no_nameerror(tmp_path: Path) -> None:
    cs = """public interface IUserService {
    string Run(string name);
}
public class UserService : IUserService {
    public string Run(string name) {
        return name;
    }
}
"""
    _write(tmp_path, "Service.cs", cs)
    sg = call_chain_engine.CallSupergraph(tmp_path)
    iface = _SymbolNode(
        symbol_id="iface",
        file_path="Service.cs",
        name="Run",
        qualified_name="IUserService.Run",
        kind="method",
        parent_name="IUserService",
        signature="string Run(string name)",
        line_start=2,
        line_end=2,
        decorators=[],
        language="csharp",
        family="csharp",
        is_declaration=True,
        is_entrypoint=False,
    )
    impl = _SymbolNode(
        symbol_id="impl",
        file_path="Service.cs",
        name="Run",
        qualified_name="UserService.Run",
        kind="method",
        parent_name="UserService",
        signature="public string Run(string name)",
        line_start=5,
        line_end=7,
        decorators=[],
        language="csharp",
        family="csharp",
        is_declaration=False,
        is_entrypoint=False,
    )
    sg.symbols["iface"] = iface
    sg.symbols["impl"] = impl
    sg.by_file["Service.cs"] = ["iface", "impl"]
    sg._add_edge(
        SupergraphEdge(
            src_id="iface", dst_id="impl", edge_kind="polymorphic_impl", line=5, confidence=0.85
        )
    )
    chain = TracedCallChain(
        chain_id="cs-1",
        entrypoint_id="iface",
        entrypoint_label="IUserService.Run",
        entrypoint_file="Service.cs",
        sink_id="impl",
        sink_label="UserService.Run",
        sink_file="Service.cs",
        sink_line=6,
        hops=[
            {"symbol_id": "iface", "symbol": "IUserService.Run", "file_path": "Service.cs", "line": 2},
            {"symbol_id": "impl", "symbol": "UserService.Run", "file_path": "Service.cs", "line": 6},
        ],
        files=["Service.cs"],
        edge_kinds=["polymorphic_impl"],
        guards_along_chain=[],
        hop_count=2,
        cwe_id="CWE-89",
        pattern_id="sql",
        severity="high",
    )
    summaries = sg.compute_compositional_summaries([chain])
    assert "Service.cs::IUserService.Run" in summaries
    assert "name" in summaries["Service.cs::IUserService.Run"].tainted_params_to_return


def test_w1_eng_8_compose_attack_chains_includes_tier_a_live_verified() -> None:
    findings = [
        {
            "finding_id": "f-auth",
            "title": "Auth bypass on /var/uploads/plugin.py",
            "cwe_id": "CWE-287",
            "severity": "high",
            "file_path": "app/auth.py",
            "line_start": 10,
            "line_end": 18,
            "code_snippet": "open('/var/uploads/plugin.py')",
            "hard_gate_passed": True,
            "verification_tier": "tier_a_live_verified",
            "verification_status": "live_confirmed",
            "evidence_chain": [{"file_path": "app/auth.py", "line": 12, "code_snippet": "/var/uploads/plugin.py"}],
        },
        {
            "finding_id": "f-rce",
            "title": "Command injection on /var/uploads/plugin.py",
            "cwe_id": "CWE-78",
            "severity": "critical",
            "file_path": "app/exec.py",
            "line_start": 30,
            "line_end": 38,
            "code_snippet": "os.system('/var/uploads/plugin.py')",
            "hard_gate_passed": True,
            "verification_tier": "tier_a_live_verified",
            "verification_status": "live_confirmed",
            "evidence_chain": [{"file_path": "app/exec.py", "line": 33, "code_snippet": "/var/uploads/plugin.py"}],
        },
    ]
    chains = attack_chain_composer.compose_attack_chains(findings)
    assert chains
    assert chains[0]["chain_confidence"] == "confirmed"


def test_w1_eng_8_cross_file_go_and_rust_methods_by_class(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "pkg/server.go",
        """package pkg
type Store interface {
    Exec(cmd string)
}
type Server struct {
    store Store
}
""",
    )
    _write(
        tmp_path,
        "pkg/handlers.go",
        """package pkg
import "os/exec"
func (s *Server) Exec(cmd string) {
    exec.Command("sh", "-c", cmd)
}
""",
    )
    _write(
        tmp_path,
        "src/models.rs",
        """pub struct Worker {
    pub runner: Runner,
}
pub struct Runner {}
""",
    )
    _write(
        tmp_path,
        "src/worker_impl.rs",
        """impl Runner {
    pub fn run_cmd(&self, cmd: &str) {
        let _ = cmd;
    }
}
impl Worker {
    pub fn handle(&self, cmd: &str) {
        self.runner.run_cmd(cmd);
    }
}
""",
    )
    idx = CodeIndex(tmp_path)
    idx.build()
    try:
        sg = call_chain_engine.CallSupergraph.from_code_index(idx)
    finally:
        idx.close()

    server_cid = sg.classes_by_name["Server"][0]
    assert sg.methods_by_class[server_cid].get("Exec")
    iface_cid = sg.classes_by_name["Store"][0]
    assert server_cid in sg.class_impls.get(iface_cid, ())

    runner_cid = sg.classes_by_name["Runner"][0]
    worker_cid = sg.classes_by_name["Worker"][0]
    assert sg.methods_by_class[runner_cid].get("run_cmd")
    assert sg.methods_by_class[worker_cid].get("handle")
    handle_id = sg.methods_by_class[worker_cid]["handle"][0]
    run_cmd_id = sg.methods_by_class[runner_cid]["run_cmd"][0]
    assert any(e.dst_id == run_cmd_id for e in sg.out_edges.get(handle_id, ()))


def test_w1_eng_8_build_call_chain_packet_preserves_sink_and_sanitizers(tmp_path: Path) -> None:
    _write(tmp_path, "a.py", "def entry(x):\n" + "    y = x\n" * 60 + "    return mid(y)\n")
    _write(tmp_path, "b.py", "def mid(y):\n    return sink(y)\n")
    _write(tmp_path, "c.py", "import shlex\ndef sink(z):\n    return shlex.quote(z)\n")

    sg = call_chain_engine.CallSupergraph(tmp_path)
    for sid, fname, line_end in (("s1", "a.py", 62), ("s2", "b.py", 2), ("s3", "c.py", 3)):
        sg.symbols[sid] = _SymbolNode(
            symbol_id=sid,
            file_path=fname,
            name=sid,
            qualified_name=sid,
            kind="function",
            parent_name=None,
            signature=f"def {sid}(x)",
            line_start=1,
            line_end=line_end,
            decorators=[],
            language="python",
            family="python",
            is_declaration=False,
            is_entrypoint=(sid == "s1"),
        )
    chain = TracedCallChain(
        chain_id="pkt-1",
        entrypoint_id="s1",
        entrypoint_label="s1",
        entrypoint_file="a.py",
        sink_id="s3",
        sink_label="s3",
        sink_file="c.py",
        sink_line=3,
        hops=[
            {"symbol_id": "s1", "symbol": "s1", "file_path": "a.py", "line": 1},
            {"symbol_id": "s2", "symbol": "s2", "file_path": "b.py", "line": 1},
            {"symbol_id": "s3", "symbol": "s3", "file_path": "c.py", "line": 1},
        ],
        files=["a.py", "b.py", "c.py"],
        edge_kinds=["direct", "direct"],
        guards_along_chain=[],
        hop_count=3,
        cwe_id="CWE-78",
        pattern_id="cmd",
        severity="high",
    )
    summaries = {
        "a.py::s1": CompositionalSummaryRecord(
            symbol_key="a.py::s1",
            file_path="a.py",
            line_start=1,
            line_end=62,
            signature="def s1(x)",
            content_sha256="1",
            callee_summary_sha256="1",
            tainted_params_to_return=["x"],
        ),
        "b.py::s2": CompositionalSummaryRecord(
            symbol_key="b.py::s2",
            file_path="b.py",
            line_start=1,
            line_end=2,
            signature="def s2(y)",
            content_sha256="2",
            callee_summary_sha256="2",
            tainted_params_to_return=["y"],
        ),
        "c.py::s3": CompositionalSummaryRecord(
            symbol_key="c.py::s3",
            file_path="c.py",
            line_start=1,
            line_end=3,
            signature="def s3(z)",
            content_sha256="3",
            callee_summary_sha256="3",
            tainted_params_to_sink=["z"],
            sinks_reached=["os.system"],
            sanitizers=["shlex.quote"],
        ),
    }
    pkt = sg.build_call_chain_packet(chain, summaries, max_total_chars=600)
    assert pkt["truncated"] is True
    assert len(pkt["hops"]) == 3
    assert pkt["hops"][-1]["symbol"] == "s3"
    assert pkt["sanitized_hops"] and pkt["sanitized_hops"][0]["sanitizers"] == ["shlex.quote"]
    assert pkt["taint_connected"] is False


def test_w1_eng_8_trace_supergraph_routes_ignores_enclosing_controller_class(
    tmp_path: Path,
) -> None:
    java_src = """@RestController
public class OrderController {
    @Scheduled(fixedDelay = 1000)
    public void syncSession() {
        jdbcTemplate.update("INSERT INTO audit_log(msg) VALUES (?)", msg);
    }
}
"""
    _write(tmp_path, "OrderController.java", java_src)
    sg = call_chain_engine.CallSupergraph(tmp_path)
    sg.symbols["cls"] = _SymbolNode(
        symbol_id="cls",
        file_path="OrderController.java",
        name="OrderController",
        qualified_name="OrderController",
        kind="class",
        parent_name=None,
        signature="class OrderController",
        line_start=1,
        line_end=7,
        decorators=["@RestController"],
        language="java",
        family="jvm",
        is_declaration=False,
        is_entrypoint=True,
    )
    sg.symbols["mth"] = _SymbolNode(
        symbol_id="mth",
        file_path="OrderController.java",
        name="syncSession",
        qualified_name="OrderController.syncSession",
        kind="method",
        parent_name="OrderController",
        signature="public void syncSession()",
        line_start=3,
        line_end=6,
        decorators=["@Scheduled(fixedDelay = 1000)"],
        language="java",
        family="jvm",
        is_declaration=False,
        is_entrypoint=False,
    )
    sg.by_file["OrderController.java"] = ["cls", "mth"]
    route_idx = second_order_bridge._build_route_index([])
    routes = second_order_bridge._trace_supergraph_routes(
        "OrderController.java", "OrderController.syncSession", 5, route_idx, sg
    )
    assert routes == []


# ---------------------------------------------------------------------------
# w1-eng-9: variant_sweeper ReDoS/$VAR, SAST snippet redaction, store concurrency, Go versions
# ---------------------------------------------------------------------------


def test_w1_eng_9_variant_sweeper_redos_and_metavar_validation(
    tmp_path: Path, monkeypatch
) -> None:
    for bad in ("((a+))+b", "(a|a)+b", "(a{1,5})+b", "((a+))+$VAR", "((($VAR"):
        with pytest.raises(ValueError):
            variant_sweeper.validate_custom_pattern(bad)

    with pytest.raises(ValueError):
        variant_sweeper.validate_custom_pattern("$VAR([", allow_ast_grep=False)

    assert variant_sweeper.validate_custom_pattern("eval($ARG)") == ("eval($ARG)", True)
    assert variant_sweeper.validate_custom_pattern(r"\b(?:execute|raw)\s*\(") == (
        r"\b(?:execute|raw)\s*\(",
        False,
    )

    _write(tmp_path, "app.py", "eval(user_input)\n")
    seen_langs: list[str] = []

    def fake_ast_sweep(*args, **kwargs):
        seen_langs.append(kwargs["language"])
        return []

    monkeypatch.setattr(variant_sweeper, "_try_ast_grep_sweep", fake_ast_sweep)
    engine, _ = variant_sweeper.sweep_workspace_variants(
        tmp_path,
        pattern="eval($ARG)",
        is_ast_grep_pattern=True,
        project_id="p1",
        project_name="p1",
        origin_project_id="p1",
        origin_file_path=None,
        origin_line_start=None,
        origin_line_end=None,
    )
    assert engine == "ast_grep"
    assert seen_langs == ["python"]

    empty_dir = tmp_path / "empty_ws"
    empty_dir.mkdir()
    with pytest.raises(ValueError):
        variant_sweeper.sweep_workspace_variants(
            empty_dir,
            pattern="eval($ARG)",
            is_ast_grep_pattern=True,
            project_id="p1",
            project_name="p1",
            origin_project_id="p1",
            origin_file_path=None,
            origin_line_start=None,
            origin_line_end=None,
        )


def test_w1_eng_9_sast_normalizer_redacts_secrets_in_snippet_and_message() -> None:
    semgrep = {
        "results": [
            {
                "check_id": "python.lang.security.hardcoded-key",
                "path": "/workspace/settings.py",
                "start": {"line": 4},
                "end": {"line": 4},
                "extra": {
                    "message": "Found API key sk-proj-1234567890abcdefghijklmnop",
                    "severity": "ERROR",
                    "metadata": {"cwe": "CWE-798"},
                    "lines": 'API_KEY = "AKIA1234567890ABCDEF"',
                },
            }
        ]
    }
    (sig,) = normalize_report("semgrep", semgrep)
    assert "AKIA1234567890ABCDEF" not in sig.snippet
    assert "sk-proj-1234567890abcdefghijklmnop" not in sig.message
    assert sig.cwe_id == "CWE-798"


def test_w1_eng_9_offline_vuln_db_threadsafe_swap_and_oserror_resilience(tmp_path: Path) -> None:
    store = OfflineVulnDbStore(data_dir=tmp_path / "db")
    bundle_a = json.dumps(
        [
            {
                "id": "OSV-CONC-1",
                "ecosystem": "PyPI",
                "package": "demo-pkg",
                "severity": "high",
                "affected_ranges": [{"introduced": "0", "fixed": "1.2.0"}],
            }
        ]
    ).encode("utf-8")
    bundle_b = json.dumps(
        [
            {
                "id": "OSV-CONC-2",
                "ecosystem": "PyPI",
                "package": "other-pkg",
                "severity": "high",
                "affected_ranges": [{"introduced": "0", "fixed": "2.0.0"}],
            }
        ]
    ).encode("utf-8")

    # Pre-seed bundle_b to confirm surviving bundles remain loaded even if one entry fails/vanishes.
    info_b = store.import_osv_bundle(bundle_b, "b.json")
    b_id = info_b["bundle"]["id"]
    broken_dir = store._bundles_dir / "b-broken0000000000"
    broken_dir.mkdir(parents=True)
    (broken_dir / "manifest.json").write_text("{invalid", encoding="utf-8")
    (broken_dir / "advisories.json").write_text("[]", encoding="utf-8")
    store._reload()
    assert any(c["id"] == "OSV-CONC-2" for c in store.all_cves())

    errors: list[BaseException] = []

    def _worker(i: int) -> None:
        try:
            res = store.import_osv_bundle(bundle_a, f"a-{i}.json")
            if i % 3 == 0:
                store.delete_bundle(res["bundle"]["id"])
        except BaseException as exc:  # pragma: no cover - test asserts empty
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(_worker, range(12)))
    assert not errors
    assert any(b["id"] == b_id for b in store.stats()["bundles"])

    # Simulate disappearing directory during _reload() loop
    orig_resolve = Path.resolve

    def flaky_resolve(self: Path, strict: bool = False):
        if self.name == "b-broken0000000000" and strict:
            raise FileNotFoundError("vanished")
        return orig_resolve(self, strict=strict)

    # Confirm per-entry OSError does not drop valid bundle_b
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(Path, "resolve", flaky_resolve)
        store._reload()
    assert any(c["id"] == "OSV-CONC-2" for c in store.all_cves())


def test_w1_eng_9_go_pseudo_version_and_hyphen_revisions() -> None:
    assert (
        compare_versions(
            "v0.0.0-20210101120000-abcdef123456",
            "v0.0.0-20230601120000-fedcba654321",
        )
        == -1
    )
    assert (
        is_version_affected(
            "v0.0.0-20210101120000-abcdef123456",
            [{"introduced": "0", "fixed": "v0.0.0-20230601120000-fedcba654321"}],
        )
        is True
    )
    assert (
        is_version_affected(
            "v0.0.0-20240101120000-abcdef123456",
            [{"introduced": "0", "fixed": "v0.0.0-20230601120000-fedcba654321"}],
        )
        is False
    )
    assert compare_versions("v1.2.4-0.20210101120000-abcdef", "v1.2.4") == -1
    assert compare_versions("1.2.3-1", "1.2.3-2") == -1
    assert compare_versions("1.2.3+build1", "1.2.3+build2") == 0


# ---------------------------------------------------------------------------
# w1-eng-12: copilot_service fence-safe truncation & error handling, Java getters
# ---------------------------------------------------------------------------


async def test_w1_eng_12_copilot_fence_safe_truncation_and_bad_args(
    tmp_path: Path,
) -> None:
    _write(
        tmp_path,
        "big.py",
        "\n".join(f"line_{i} = '{'x' * 90}'" for i in range(1, 220)),
    )

    class _DummyRes:
        def scalars(self):
            return self

        def all(self):
            return []

    class _DummyDB:
        async def execute(self, *args, **kwargs):
            return _DummyRes()

        async def commit(self) -> None:
            return None

    observed_tool_msgs: list[str] = []
    turn = {"n": 0}

    class _FakeLLM:
        async def chat_completion(self, messages, tools=None, tool_choice=None):
            turn["n"] += 1
            if turn["n"] == 1:
                return {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "t1",
                            "function": {
                                "name": "read_code",
                                "arguments": json.dumps(
                                    {"file_path": "big.py", "start_line": 1, "end_line": 180}
                                ),
                            },
                        },
                        {
                            "id": "t2",
                            "function": {
                                "name": "search_code",
                                "arguments": json.dumps({"query": "$VAR([", "is_regex": True}),
                            },
                        },
                        {
                            "id": "t3",
                            "function": {
                                "name": "read_code",
                                "arguments": json.dumps(
                                    {"file_path": "big.py", "start_line": "10-20"}
                                ),
                            },
                        },
                        {
                            "id": "t4",
                            "function": {
                                "name": "trace_call_chain",
                                "arguments": json.dumps({"symbol_name": "foo", "max_hops": "all"}),
                            },
                        },
                    ],
                }
            for m in messages:
                if m.get("role") == "tool":
                    observed_tool_msgs.append(m["content"])
            return {"content": "Checked big.py:1."}

    task = AgentTask(id="task-1", project_id="proj-1", status="completed", audit_plan={})

    res = await copilot_service.ask_copilot(
        _DummyDB(),
        task=task,
        workspace_root=tmp_path,
        llm_service=_FakeLLM(),
        question="Inspect big.py",
        allow_sandbox=False,
        promote_findings=False,
    )
    assert res["answer"] == "Checked big.py:1."
    assert len(observed_tool_msgs) == 4
    read_payload = json.loads(observed_tool_msgs[0])
    assert len(observed_tool_msgs[0]) <= 8000
    fence_open = re.search(r"<UNTRUSTED_CODE_([A-Za-z0-9_-]+)\b", read_payload["content"])
    assert fence_open is not None
    assert f"</UNTRUSTED_CODE_{fence_open.group(1)}>" in read_payload["content"]

    assert "error" in json.loads(observed_tool_msgs[1])
    assert "error" in json.loads(observed_tool_msgs[2])
    assert "error" in json.loads(observed_tool_msgs[3])

    # Verify _serialize_tool_output preserves closing fence even under heavy JSON escaping
    heavy_body = ('"' + ("a" * 100) + '"\n') * 120
    fenced = copilot_service.wrap_untrusted_code(heavy_body, label="sandbox_stdout")
    serialized = copilot_service._serialize_tool_output({"stdout": fenced, "exit_code": 0})
    assert len(serialized) <= 8000
    parsed = json.loads(serialized)
    m_open = re.search(r"<UNTRUSTED_CODE_([A-Za-z0-9_-]+)\b", parsed["stdout"])
    assert m_open is not None
    assert f"</UNTRUSTED_CODE_{m_open.group(1)}>" in parsed["stdout"]


def test_w1_eng_12_java_dto_getter_numeric_tampering(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "OrderController.java",
        """public class OrderController {
    public void payVuln(OrderReq orderReq) {
        billingService.charge(orderReq.getPrice());
    }
    public void payMul(OrderReq orderReq) {
        BigDecimal total = orderReq.getPrice().multiply(qty);
    }
    public void paySet(OrderReq orderReq) {
        order.setPrice(orderReq.getPrice());
    }
    public void paySafe(OrderReq orderReq) {
        if (orderReq.getAmount() <= 0) {
            throw new IllegalArgumentException("bad");
        }
        billingService.charge(orderReq.getAmount());
    }
}
""",
    )
    routes = [
        {
            "method": "POST",
            "path": "/api/orders/vuln",
            "file_path": "OrderController.java",
            "line": 2,
            "handler": "payVuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/orders/mul",
            "file_path": "OrderController.java",
            "line": 5,
            "handler": "payMul",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/orders/set",
            "file_path": "OrderController.java",
            "line": 8,
            "handler": "paySet",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/orders/safe",
            "file_path": "OrderController.java",
            "line": 11,
            "handler": "paySafe",
            "guard_status": "authenticated_only",
        },
    ]
    anomalies = business_logic_analyzer.analyze_business_logic_anomalies(tmp_path, routes)
    num_paths = {a["path"] for a in anomalies if a["kind"] == "numeric_tampering"}
    assert "/api/orders/vuln" in num_paths
    assert "/api/orders/mul" in num_paths
    assert "/api/orders/set" in num_paths
    assert "/api/orders/safe" not in num_paths
