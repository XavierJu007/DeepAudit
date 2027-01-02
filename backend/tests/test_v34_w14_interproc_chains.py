"""Tests for ShadowLens v34 Wave 14 inter-procedural chain deepening (callbacks, DI, 6-hop cycles, sink-specific sanitizers)."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.services.audit_engine.call_chain_engine import CallSupergraph
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.interproc.chain_propagator import _trace_chains
from app.services.audit_engine.interproc.models import (
    FunctionTaintSummary,
    _FieldEdge,
    _FuncMeta,
)
from app.services.audit_engine.interproc_taint import build_interprocedural_taint_report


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


def test_higher_order_callback_argument_taint_flow_python_and_ts(tmp_path: Path) -> None:
    py_report = _build_report(
        tmp_path / "py_cb",
        {
            "callbacks.py": """
import os
import shlex

def run_sink(cmd: str):
    os.system(cmd)

def noop_sink(cmd: str):
    return len(cmd)

def apply_cb(payload: str, cb):
    return cb(payload)

def apply_cb_rev(cb, payload: str):
    return cb(payload)

def mid_hof(payload: str, cb):
    return apply_cb(payload, cb)

def passthrough_tx(val: str):
    return val

def clean_tx(val: str):
    return shlex.quote(val)

def const_tx(val: str):
    return "safe_constant"

def entry_named_cb(user_cmd: str):
    return apply_cb(user_cmd, run_sink)

def entry_rev_cb(user_cmd: str):
    return apply_cb_rev(run_sink, user_cmd)

def entry_multihop_hof(user_cmd: str):
    return mid_hof(user_cmd, run_sink)

def entry_multihop_inline_lambda(user_cmd: str):
    return mid_hof(user_cmd, lambda c: os.system(c))

def entry_inline_lambda(user_cmd: str):
    return apply_cb(user_cmd, lambda c: os.system(c))

def entry_wrapper_return_tainted(user_cmd: str):
    out = apply_cb(user_cmd, passthrough_tx)
    os.system(out)

def entry_good_noop(user_cmd: str):
    return apply_cb(user_cmd, noop_sink)

def entry_clean_cb_ret(user_cmd: str):
    safe = apply_cb(user_cmd, clean_tx)
    os.system(safe)

def entry_const_cb_ret(user_cmd: str):
    safe = apply_cb(user_cmd, const_tx)
    os.system(safe)
""",
        },
    )

    unsan_sources = {c["hops"][0]["name"]: c for c in py_report["chains"]}
    assert "entry_named_cb" in unsan_sources
    assert [h["name"] for h in unsan_sources["entry_named_cb"]["hops"]] == [
        "entry_named_cb",
        "apply_cb",
        "run_sink",
    ]
    assert unsan_sources["entry_named_cb"]["closure_hops"]

    assert "entry_rev_cb" in unsan_sources
    assert [h["name"] for h in unsan_sources["entry_rev_cb"]["hops"]] == [
        "entry_rev_cb",
        "apply_cb_rev",
        "run_sink",
    ]

    assert "entry_multihop_hof" in unsan_sources
    assert [h["name"] for h in unsan_sources["entry_multihop_hof"]["hops"]] == [
        "entry_multihop_hof",
        "mid_hof",
        "apply_cb",
        "run_sink",
    ]

    assert "entry_inline_lambda" in unsan_sources
    assert unsan_sources["entry_inline_lambda"]["closure_hops"]
    assert "entry_multihop_inline_lambda" in unsan_sources
    assert unsan_sources["entry_multihop_inline_lambda"]["closure_hops"]
    assert "entry_wrapper_return_tainted" in unsan_sources

    # Negative controls: noop callback, constant-returning callback, and sanitized-returning callback
    assert "entry_good_noop" not in unsan_sources
    assert "entry_const_cb_ret" not in unsan_sources
    assert "entry_clean_cb_ret" not in unsan_sources
    assert any(
        p["hops"][0]["name"] == "entry_clean_cb_ret"
        and p["sanitized"] is True
        and "shlex.quote" in p["sanitizer_notes"]
        for p in py_report["sanitized_paths"]
    )
    assert not any(
        p["hops"][0]["name"] == "entry_const_cb_ret" for p in py_report["sanitized_paths"]
    )

    # TypeScript higher-order callback argument flow
    ts_report = _build_report(
        tmp_path / "ts_cb",
        {
            "src/cb.ts": """
import { exec } from "child_process";

export function dangerousSink(cmd: string): void {
    exec(cmd);
}

export function applyCallback(payload: string, cb: (x: string) => void): void {
    cb(payload);
}

export function routeHandler(raw: string): void {
    applyCallback(raw, dangerousSink);
}

export function routeInline(raw: string): void {
    applyCallback(raw, (v: string) => {
        exec(v);
    });
}
""",
        },
    )
    ts_sources = {
        c["hops"][0]["name"]: c for c in ts_report["chains"] if c["sink_kind"] == "cmd_exec"
    }
    assert "routeHandler" in ts_sources
    assert [h["name"] for h in ts_sources["routeHandler"]["hops"]] == [
        "routeHandler",
        "applyCallback",
        "dangerousSink",
    ]
    assert "routeInline" in ts_sources


def test_wrapper_returned_closure_and_arg_specificity_negative_control(tmp_path: Path) -> None:
    report = _build_report(
        tmp_path,
        {
            "wrappers.py": """
import os
import shlex

def sink_target(cmd: str):
    os.system(cmd)

def make_reader(cmd: str):
    def inner():
        return cmd
    return inner

def make_deferred_exec():
    def inner(cmd: str):
        os.system(cmd)
    return inner

def make_safe_wrapper():
    def inner(cmd: str):
        return shlex.quote(cmd)
    return inner

def make_bound(cb):
    def inner(cmd: str):
        return cb(cmd)
    return inner

def apply_sanitized(payload: str, cb):
    return cb(shlex.quote(payload))

def apply_field(dto, cb):
    return cb(dto["cmd"])

def apply_first_only(first_arg: str, ignored_arg: str, cb):
    return cb(first_arg)

def entry_returned_reader(user_cmd: str):
    fn = make_reader(user_cmd)
    os.system(fn())

def entry_deferred_exec(user_cmd: str):
    runner = make_deferred_exec()
    runner(user_cmd)

def entry_bound_callback_pos(user_cmd: str):
    fn = make_bound(sink_target)
    fn(user_cmd)

def entry_bound_callback_neg(user_cmd: str):
    fn = make_bound(noop_cb)
    fn(user_cmd)

def noop_cb(cmd: str):
    return len(cmd)

def entry_sanitized_by_hof(user_cmd: str):
    return apply_sanitized(user_cmd, sink_target)

def entry_field_cb_pos(user_cmd: str):
    dto = {"cmd": user_cmd, "safe": "ok"}
    return apply_field(dto, sink_target)

def entry_field_cb_neg(user_cmd: str):
    dto = {"cmd": "constant", "safe": user_cmd}
    return apply_field(dto, sink_target)

def entry_safe_returned_wrapper(user_cmd: str):
    cleaner = make_safe_wrapper()
    os.system(cleaner(user_cmd))

def entry_wrong_param_negative(user_cmd: str):
    return apply_first_only("constant_safe", user_cmd, sink_target)
""",
        },
    )
    unsan_names = {c["hops"][0]["name"] for c in report["chains"]}
    assert "entry_returned_reader" in unsan_names
    assert "entry_deferred_exec" in unsan_names
    assert "entry_bound_callback_pos" in unsan_names
    assert "entry_field_cb_pos" in unsan_names
    # Negative controls
    assert "entry_safe_returned_wrapper" not in unsan_names
    assert "entry_wrong_param_negative" not in unsan_names
    assert "entry_bound_callback_neg" not in unsan_names
    assert "entry_sanitized_by_hof" not in unsan_names
    assert "entry_field_cb_neg" not in unsan_names
    assert any(
        p["hops"][0]["name"] == "entry_safe_returned_wrapper"
        and "shlex.quote" in p["sanitizer_notes"]
        for p in report["sanitized_paths"]
    )
    assert any(
        p["hops"][0]["name"] == "entry_sanitized_by_hof" and "shlex.quote" in p["sanitizer_notes"]
        for p in report["sanitized_paths"]
    )


def test_di_interface_to_impl_multihop_and_stub_dispatch_kind(tmp_path: Path) -> None:
    # 1) Multi-hop Java Spring DI: Controller -> Service (di_injection) -> Executor (di_injection) -> sink
    spring_dir = tmp_path / "spring_multihop"
    spring_report = _build_report(
        spring_dir,
        {
            "src/CmdExecutor.java": """
public interface CmdExecutor {
    String execCmd(String cmd);
}
""",
            "src/ShellExecutorImpl.java": """
import org.springframework.stereotype.Service;

@Service
public class ShellExecutorImpl implements CmdExecutor {
    public String execCmd(String cmd) {
        try {
            Runtime.getRuntime().exec(cmd);
        } catch (Exception e) {}
        return "done";
    }
}
""",
            "src/TaskService.java": """
public interface TaskService {
    String process(String input);
}
""",
            "src/TaskServiceImpl.java": """
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class TaskServiceImpl implements TaskService {
    @Autowired
    private CmdExecutor cmdExecutor;

    public String process(String input) {
        return cmdExecutor.execCmd(input);
    }
}
""",
            "src/TaskController.java": """
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class TaskController {
    @Autowired
    private TaskService taskService;

    public String submit(String cmd) {
        return taskService.process(cmd);
    }
}
""",
        },
    )
    matches = [
        c
        for c in spring_report["chains"]
        if c["sink_kind"] == "cmd_exec" and c["hops"][0]["name"] == "submit"
    ]
    assert matches, f"expected multi-hop Spring DI chain, got {spring_report}"
    chain = matches[0]
    assert [h["name"] for h in chain["hops"]] == ["submit", "process", "execCmd"]
    assert len(chain["dispatch_hops"]) == 2
    assert all(dh["edge_kind"] == "di_injection" for dh in chain["dispatch_hops"])
    assert [s["dispatch_kind"] for s in chain["step_locations"]] == [
        None,
        "di_injection",
        "di_injection",
    ]

    # 2) Interface stub -> concrete impl propagation when CallSupergraph uses polymorphic_impl/di_binding
    stub_dir = tmp_path / "iface_stub"
    _write(
        stub_dir,
        "svc.py",
        """
import os

class Runner:
    def run(self, cmd: str):
        pass

class ShellRunner(Runner):
    def run(self, cmd: str):
        os.system(cmd)

def entry(user_cmd: str, r):
    return r.run(user_cmd)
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
        is_entrypoint: bool = False
        is_declaration: bool = False

    @dataclass
    class _Edge:
        src_id: str
        dst_id: str
        edge_kind: str
        line: int
        confidence: float = 0.85
        detail: str = ""

    @dataclass
    class _Graph:
        symbols: dict[str, Any] = field(default_factory=dict)
        out_edges: dict[str, list[Any]] = field(default_factory=dict)
        in_edges: dict[str, list[Any]] = field(default_factory=dict)
        entrypoints: list[str] = field(default_factory=list)

    sg = _Graph(
        symbols={
            "ep": _Sym(
                "ep",
                "svc.py",
                "entry",
                "entry",
                "function",
                None,
                "def entry(user_cmd: str, r)",
                12,
                13,
                "python",
                is_entrypoint=True,
            ),
            "iface": _Sym(
                "iface",
                "svc.py",
                "run",
                "Runner.run",
                "method",
                "Runner",
                "def run(self, cmd: str)",
                5,
                6,
                "python",
                is_declaration=True,
            ),
            "impl": _Sym(
                "impl",
                "svc.py",
                "run",
                "ShellRunner.run",
                "method",
                "ShellRunner",
                "def run(self, cmd: str)",
                9,
                10,
                "python",
            ),
        },
        out_edges={
            "ep": [_Edge("ep", "iface", "di_binding", 13, detail="Runner.run")],
            "iface": [
                _Edge(
                    "iface", "impl", "polymorphic_impl", 9, detail="Runner.run -> ShellRunner.run"
                )
            ],
        },
        in_edges={
            "iface": [_Edge("ep", "iface", "di_binding", 13)],
            "impl": [_Edge("iface", "impl", "polymorphic_impl", 9)],
        },
        entrypoints=["ep"],
    )
    stub_rep = build_interprocedural_taint_report(stub_dir, sg, max_hops=6)
    assert stub_rep["chains"], f"expected stub interface dispatch chain, got {stub_rep}"
    schain = stub_rep["chains"][0]
    assert [h["name"] for h in schain["hops"]] == ["entry", "run", "run"]
    assert schain["dispatch_hops"]
    assert schain["step_locations"][1]["dispatch_kind"] == "di_injection"
    assert schain["step_locations"][2]["dispatch_kind"] == "virtual_dispatch"


def test_six_hop_cycle_safe_stitching_and_dense_cyclic_budget(tmp_path: Path) -> None:
    # 1) 6-hop chain embedded in a multi-cycle + self-loop graph
    cyc_dir = tmp_path / "cyc6"
    report6 = _build_report(
        cyc_dir,
        {
            "chain6.py": """
import os

def entry(cmd: str, n: int):
    return h1(cmd, n)

def h1(cmd: str, n: int):
    if n > 0:
        return h2(cmd, n - 1)
    return h2(cmd, 0)

def h2(cmd: str, n: int):
    if n > 10:
        return h1(cmd, n - 1)
    return h3(cmd, n)

def h3(cmd: str, n: int):
    if n > 20:
        return h1(cmd, n - 1)
    return h4(cmd, n)

def h4(cmd: str, n: int):
    if n > 30:
        return h4(cmd, n - 1)
    return h5(cmd)

def h5(cmd: str):
    return sink_exec(cmd)

def sink_exec(cmd: str):
    os.system(cmd)
""",
        },
        max_hops=6,
    )
    matches = [
        c
        for c in report6["chains"]
        if c["sink_kind"] == "cmd_exec" and c["hops"][0]["name"] == "entry"
    ]
    assert matches, f"expected 6-hop cyclic chain with max_hops=6, got {report6}"
    assert [h["name"] for h in matches[0]["hops"]] == [
        "entry",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "sink_exec",
    ]

    # Negative control: max_hops=5 excludes the 6-hop chain
    report5 = _build_report(cyc_dir, {}, max_hops=5)
    assert not any(
        c["hops"][0]["name"] == "entry" and c["sink_kind"] == "cmd_exec" for c in report5["chains"]
    )

    # 2) Dense 18-node cyclic graph with multiple sanitizers finishes in < 100ms
    dense_dir = tmp_path / "dense18"
    dense_dir.mkdir(parents=True, exist_ok=True)
    n_nodes = 18
    degree = 8
    src_lines = ["import os, html, shlex, urllib.parse"]
    sans = ["html.escape(x)", "shlex.quote(x)", "urllib.parse.quote(x)", "os.path.basename(x)"]

    @dataclass
    class _DSym:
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
    class _DEdge:
        src_id: str
        dst_id: str
        edge_kind: str = "direct"
        line: int = 2
        confidence: float = 1.0

    @dataclass
    class _DGraph:
        symbols: dict[str, Any] = field(default_factory=dict)
        out_edges: dict[str, list[Any]] = field(default_factory=dict)
        in_edges: dict[str, list[Any]] = field(default_factory=dict)
        entrypoints: list[str] = field(default_factory=list)

    dg = _DGraph()
    for i in range(n_nodes):
        start = len(src_lines) + 1
        fn_body = []
        for k in range(1, degree + 1):
            arg = sans[(i + k) % 4] if k % 2 == 0 else "x"
            fn_body.append(f"    f{(i + k) % n_nodes}({arg})")
        if i == n_nodes - 1:
            fn_body.append("    os.system(x)")
        fn_code = f"def f{i}(x: str):\n" + "\n".join(fn_body) + "\n    return x"
        src_lines.extend(fn_code.splitlines())
        end = len(src_lines)
        sid = f"d{i}"
        dg.symbols[sid] = _DSym(
            sid,
            "dense.py",
            f"f{i}",
            f"f{i}",
            "function",
            None,
            f"def f{i}(x: str)",
            start,
            end,
            "python",
            True,
        )
        dg.entrypoints.append(sid)
    (dense_dir / "dense.py").write_text("\n".join(src_lines), encoding="utf-8")
    for i in range(n_nodes):
        sid = f"d{i}"
        dg.out_edges[sid] = []
        dg.in_edges.setdefault(sid, [])
        for k in range(1, degree + 1):
            dst = f"d{(i + k) % n_nodes}"
            edge = _DEdge(sid, dst, line=dg.symbols[sid].line_start + k)
            dg.out_edges[sid].append(edge)
            dg.in_edges.setdefault(dst, []).append(edge)

    # Warm parser once, then measure deterministic bounded CPU execution
    build_interprocedural_taint_report(dense_dir, dg, max_hops=6)
    tc0 = time.process_time()
    tw0 = time.perf_counter()
    dense_rep = build_interprocedural_taint_report(dense_dir, dg, max_hops=6)
    cpu_ms = (time.process_time() - tc0) * 1000.0
    wall_ms = (time.perf_counter() - tw0) * 1000.0
    assert cpu_ms < 100.0, f"dense cyclic graph CPU took {cpu_ms:.2f} ms (>= 100ms)"
    assert wall_ms < 1000.0, f"dense cyclic graph wall took {wall_ms:.2f} ms"
    assert dense_rep["summary"]["scc_count"] == 1
    assert dense_rep["chains"]
    assert dense_rep["sanitized_paths"]

    # 3) _trace_chains standalone on 60-node complete-ish cyclic graph (< 50ms CPU)
    metas: dict[str, _FuncMeta] = {}
    fl_cache = {"cyc.py": ["def f(x): pass"] * 70}
    for i in range(60):
        sid = f"n{i}"
        edges = [
            _FieldEdge(
                src_idx=0,
                src_field="",
                dst_id=f"n{(i + k) % 60}",
                dst_idx=0,
                dst_field="",
                call_line=2,
            )
            for k in range(1, 20)
        ]
        if i % 2 == 0:
            edges.append(
                _FieldEdge(
                    src_idx=0,
                    src_field="",
                    dst_id=f"n{(i + 1) % 60}",
                    dst_idx=0,
                    dst_field="",
                    sanitized=True,
                    sanitizer_notes=("shlex.quote",),
                    call_line=3,
                )
            )
        f_sinks: dict[tuple[int, str], list[dict[str, Any]]] = {}
        p_sinks: dict[int, list[dict[str, Any]]] = {}
        if i == 59:
            sink_entry = {
                "sink_kind": "cmd_exec",
                "sink_label": "os.system",
                "severity": "critical",
                "line": 5,
                "snippet": "os.system(x)",
                "sanitized": False,
                "sanitizer_notes": [],
                "access_path": None,
                "field_path": "",
                "closure_hops": [],
            }
            f_sinks[(0, "")] = [sink_entry]
            p_sinks[0] = [sink_entry]
        metas[sid] = _FuncMeta(
            summary=FunctionTaintSummary(
                symbol_id=sid,
                file_path="cyc.py",
                name=f"f{i}",
                param_names=["x"],
                param_to_sinks=p_sinks,
                field_param_to_sinks=f_sinks,
            ),
            language="python",
            is_entrypoint=True,
            signature="def f(x)",
            line_start=1,
            line_end=5,
            field_callee_edges=edges,
        )
    tc1 = time.process_time()
    unsan, san = _trace_chains(sorted(metas), metas, fl_cache, tmp_path, max_hops=6, max_chains=80)
    trace_cpu_ms = (time.process_time() - tc1) * 1000.0
    assert trace_cpu_ms < 50.0, (
        f"_trace_chains CPU took {trace_cpu_ms:.2f} ms on 60-node dense cyclic graph"
    )
    assert unsan
    assert san


def test_sanitizer_by_sink_specificity_across_hops_ts_and_py(tmp_path: Path) -> None:
    # TypeScript: escapeHtml suppresses xss (document.write) across hops,
    # while leaving sql_exec (db.query) and cmd_exec (exec) unsanitized!
    ts_report = _build_report(
        tmp_path / "ts_san",
        {
            "src/san_flow.ts": """
import { exec } from "child_process";

function escapeHtml(s: string): string {
    return s;
}

export function step1Escape(raw: string, db: any): void {
    const safeHtml = escapeHtml(raw);
    step2Forward(safeHtml, db);
}

export function step2Forward(val: string, db: any): void {
    step3Sinks(val, db);
}

export function step3Sinks(val: string, db: any): void {
    document.write(val);
    db.query("SELECT * FROM users WHERE name = '" + val + "'");
    exec(val);
}

export function step1Multi(raw: string, db: any): void {
    const safeHtml = escapeHtml(raw);
    step2ShellSan(safeHtml, db);
}

export function step2ShellSan(val: string, db: any): void {
    const safeBoth = shlexQuoteCompat(val);
    step3Sinks(safeBoth, db);
}

function shlexQuoteCompat(v: string): string {
    return v;
}
""",
        },
    )
    step1_unsan = [c for c in ts_report["chains"] if c["hops"][0]["name"] == "step1Escape"]
    step1_san = [p for p in ts_report["sanitized_paths"] if p["hops"][0]["name"] == "step1Escape"]
    assert {c["sink_kind"] for c in step1_unsan} == {"sql_exec", "cmd_exec"}
    assert {p["sink_kind"] for p in step1_san} == {"xss"}
    assert "html_escape" in step1_san[0]["sanitizer_notes"]
    for unsan_chain in step1_unsan:
        assert unsan_chain["sanitized"] is False
        assert "html_escape" not in unsan_chain["sanitizer_notes"]
        assert all(not h["sanitized"] for h in unsan_chain["hops"])
        assert not any(s["role"] == "guard" for s in unsan_chain["step_locations"])

    # Python: hop0 applies html.escape, hop1 applies shlex.quote, hop2 reaches cmd_exec and sql_exec
    # (and PHP/JS style xss sink or separate multi-sink helper).
    py_report = _build_report(
        tmp_path / "py_san",
        {
            "san_hops.py": """
import html
import os
import shlex

def step_a_html(raw: str, conn):
    h = html.escape(raw)
    return step_b_both(h, conn)

def step_b_both(val: str, conn):
    cmd_safe = shlex.quote(val)
    step_c_sinks(cmd_safe, conn)

def step_c_sinks(val: str, conn):
    os.system(val)
    conn.execute("SELECT * FROM items WHERE k = '" + val + "'")

def step_html_only(raw: str, conn):
    h = html.escape(raw)
    return step_c_sinks(h, conn)
""",
        },
    )
    a_unsan = [c for c in py_report["chains"] if c["hops"][0]["name"] == "step_a_html"]
    a_san = [p for p in py_report["sanitized_paths"] if p["hops"][0]["name"] == "step_a_html"]
    assert {c["sink_kind"] for c in a_unsan} == {"sql_exec"}
    assert {p["sink_kind"] for p in a_san} == {"cmd_exec"}
    assert "shlex.quote" in a_san[0]["sanitizer_notes"]
    assert "html_escape" not in a_san[0]["sanitizer_notes"]
    assert not any(s["role"] == "guard" for s in a_unsan[0]["step_locations"])
    assert any(s["role"] == "guard" for s in a_san[0]["step_locations"])

    html_only_unsan = [c for c in py_report["chains"] if c["hops"][0]["name"] == "step_html_only"]
    assert {c["sink_kind"] for c in html_only_unsan} == {"cmd_exec", "sql_exec"}
    assert not any(p["hops"][0]["name"] == "step_html_only" for p in py_report["sanitized_paths"])

    # PHP: htmlspecialchars(..., ENT_QUOTES) suppresses echo (xss) across hops,
    # without suppressing shell_exec (cmd_exec) or mysqli_query (sql_exec).
    php_report = _build_report(
        tmp_path / "php_san",
        {
            "san_php.php": """<?php
function phpEntry($raw, $db) {
    $safe = htmlspecialchars($raw, ENT_QUOTES);
    return phpMid($safe, $db);
}

function phpMid($val, $db) {
    return phpSinks($val, $db);
}

function phpSinks($val, $db) {
    echo $val;
    shell_exec("id " . $val);
    mysqli_query($db, "SELECT * FROM users WHERE name='" . $val . "'");
}
""",
        },
    )
    php_unsan = [c for c in php_report["chains"] if c["hops"][0]["name"] == "phpEntry"]
    php_san = [p for p in php_report["sanitized_paths"] if p["hops"][0]["name"] == "phpEntry"]
    assert {c["sink_kind"] for c in php_unsan} == {"cmd_exec", "sql_exec"}
    assert {p["sink_kind"] for p in php_san} == {"xss"}
    assert "html_escape" in php_san[0]["sanitizer_notes"]


def test_di_sanitized_impl_and_zero_type_ignore(tmp_path: Path) -> None:
    report = _build_report(
        tmp_path / "di_san",
        {
            "Program.cs": """
using System.IO;

public interface IFileReader {
    string Read(string path);
}

public class SafeDiskFileReader : IFileReader {
    public string Read(string path) {
        var safeName = Path.GetFileName(path);
        return File.ReadAllText(safeName);
    }
}

public class Startup {
    public void Configure(IServiceCollection services) {
        services.AddScoped<IFileReader, SafeDiskFileReader>();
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
    assert report["chains"] == [], f"sanitized C# DI leaked unsanitized chain: {report['chains']}"
    assert any(
        p["sanitized"] is True
        and p["sink_kind"] == "path_io"
        and p["hops"][0]["name"] == "Get"
        and "Path.GetFileName" in p["sanitizer_notes"]
        for p in report["sanitized_paths"]
    )
    # No type: ignore in modified interproc modules
    interproc_dir = Path(__file__).resolve().parents[1] / "app/services/audit_engine/interproc"
    for fname in ("chain_propagator.py", "summary_builder.py"):
        src = (interproc_dir / fname).read_text(encoding="utf-8")
        assert "type: ignore" not in src, f"unexpected type: ignore in {fname}"
