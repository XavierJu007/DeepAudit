"""ShadowLens v31.0 frontier benchmark (field-sensitive taint, DI, closures, Z3, ReDoS, incremental)."""

from __future__ import annotations

import tempfile
import time
from pathlib import Path
from typing import Any

from .storage import _ratio, _sanitize_dict


def _write_benchmark_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def _build_taint_report_for_files(root: Path, files: dict[str, str]) -> dict[str, Any]:
    from ..call_chain_engine import CallSupergraph
    from ..intelligence import CodeIndex
    from ..interproc_taint import build_interprocedural_taint_report

    _write_benchmark_files(root, files)
    idx = CodeIndex(root, db_path=root / ".code_index.db")
    try:
        idx.build()
        graph = CallSupergraph.from_code_index(idx)
    finally:
        idx.close()
    return build_interprocedural_taint_report(root, graph)


def run_v31_frontier_benchmark() -> dict[str, Any]:
    """Run the ShadowLens v31.0 frontier benchmark against real Wave 1 & Wave 2 engines."""
    from ..intelligence import CodeIndex
    from ..native_live_verifier import verify_redos_backtracking
    from ..symbolic_constraint_prover import prove_code_path_constraints

    with tempfile.TemporaryDirectory(prefix="sl_v31_frontier_") as tmp:
        base = Path(tmp)

        # 1. Field-sensitive taint positive + sibling-field negative control.
        fs_pos_report = _build_taint_report_for_files(
            base / "fs_pos",
            {
                "flow.py": (
                    "import subprocess\n\n"
                    "def handle(req):\n"
                    "    dto = {}\n"
                    '    dto["raw"] = req.raw\n'
                    '    dto["safe"] = "constant"\n'
                    "    return forward(dto)\n\n"
                    "def forward(d):\n"
                    '    return subprocess.run(d["raw"], shell=True)\n'
                ),
            },
        )
        fs_pos_hit = any(
            c.get("sink_kind") == "cmd_exec"
            and not c.get("sanitized")
            and "raw" in str(c.get("access_path") or "")
            for c in (fs_pos_report.get("chains") or ())
        )
        fs_neg_report = _build_taint_report_for_files(
            base / "fs_neg",
            {
                "neg.py": (
                    "import subprocess\n\n"
                    "def handle(raw_cmd: str):\n"
                    '    dto = {"raw": raw_cmd, "safe": "echo ok"}\n'
                    "    return forward(dto)\n\n"
                    "def forward(d):\n"
                    '    return subprocess.run(d["safe"], shell=True)\n'
                ),
            },
        )
        fs_neg_clean = len(fs_neg_report.get("chains") or ()) == 0
        fs_passed = fs_pos_hit and fs_neg_clean

        # 2. Interface virtual dispatch / DI chains (Java, Go, TS, Python).
        di_cases: dict[str, bool] = {}
        java_di = _build_taint_report_for_files(
            base / "di_java",
            {
                "src/Executor.java": "public interface Executor { String run(String cmd); }\n",
                "src/ShellExecutor.java": (
                    "import org.springframework.stereotype.Service;\n"
                    "@Service\n"
                    "public class ShellExecutor implements Executor {\n"
                    "    public String run(String cmd) {\n"
                    '        try { Runtime.getRuntime().exec(cmd); } catch (Exception e) {}\n'
                    '        return "ok";\n'
                    "    }\n"
                    "}\n"
                ),
                "src/CmdController.java": (
                    "import org.springframework.beans.factory.annotation.Autowired;\n"
                    "import org.springframework.web.bind.annotation.RestController;\n"
                    "@RestController\n"
                    "public class CmdController {\n"
                    "    @Autowired private Executor executor;\n"
                    "    public String handle(String cmd) { return executor.run(cmd); }\n"
                    "}\n"
                ),
            },
        )
        di_cases["java_spring_di"] = any(
            c.get("sink_kind") == "cmd_exec"
            and any(h.get("edge_kind") == "di_injection" for h in (c.get("dispatch_hops") or ()))
            for c in (java_di.get("chains") or ())
        )

        go_di = _build_taint_report_for_files(
            base / "di_go",
            {
                "go.mod": "module example.com/dispatch\n\ngo 1.22\n",
                "runner.go": (
                    'package dispatch\nimport "os/exec"\n'
                    "type Runner interface { Run(cmd string) error }\n"
                    "type ShellRunner struct{}\n"
                    'func (s *ShellRunner) Run(cmd string) error { return exec.Command("sh", "-c", cmd).Run() }\n'
                    "func Handle(r Runner, cmd string) error { return r.Run(cmd) }\n"
                ),
            },
        )
        di_cases["go_interface_dispatch"] = any(
            c.get("sink_kind") == "cmd_exec"
            and any(
                h.get("edge_kind") == "virtual_dispatch" for h in (c.get("dispatch_hops") or ())
            )
            for c in (go_di.get("chains") or ())
        )

        ts_di = _build_taint_report_for_files(
            base / "di_ts",
            {
                "src/runner.ts": (
                    'import { exec } from "child_process";\n'
                    "export interface CommandRunner { execute(cmd: string): void; }\n"
                    "@Injectable()\n"
                    "export class ShellRunner implements CommandRunner {\n"
                    "    execute(cmd: string): void { exec(cmd); }\n"
                    "}\n"
                ),
                "src/app.controller.ts": (
                    'import { CommandRunner } from "./runner";\n'
                    "export class AppController {\n"
                    "    constructor(private readonly runner: CommandRunner) {}\n"
                    "    handle(cmd: string): void { this.runner.execute(cmd); }\n"
                    "}\n"
                ),
            },
        )
        di_cases["ts_nestjs_di"] = any(
            c.get("sink_kind") == "cmd_exec"
            and any(h.get("edge_kind") == "di_injection" for h in (c.get("dispatch_hops") or ()))
            for c in (ts_di.get("chains") or ())
        )

        py_di = _build_taint_report_for_files(
            base / "di_py",
            {
                "app.py": (
                    "import subprocess\nfrom fastapi import Depends\n\n"
                    "class CmdService:\n"
                    "    def run(self, cmd: str):\n"
                    "        return subprocess.run(cmd, shell=True)\n\n"
                    "def get_cmd_service() -> CmdService:\n"
                    "    return CmdService()\n\n"
                    "def exec_endpoint(cmd: str, svc: CmdService = Depends(get_cmd_service)):\n"
                    "    return svc.run(cmd)\n"
                ),
            },
        )
        di_cases["python_fastapi_depends"] = any(
            c.get("sink_kind") == "cmd_exec"
            and any(h.get("edge_kind") == "di_injection" for h in (c.get("dispatch_hops") or ()))
            for c in (py_di.get("chains") or ())
        )
        di_hits = sum(1 for ok in di_cases.values() if ok)
        di_total = len(di_cases)
        di_recall = _ratio(di_hits, di_total)

        # 3. Closure / async taint chains.
        closure_cases: dict[str, bool] = {}
        py_cl = _build_taint_report_for_files(
            base / "cl_py",
            {
                "closures.py": (
                    "import subprocess\n\n"
                    "def run_sink(cmd: str):\n"
                    "    return subprocess.run(cmd, shell=True)\n\n"
                    "def via_lambda(cmd: str):\n"
                    "    fn = lambda c: run_sink(c)\n"
                    "    return fn(cmd)\n"
                ),
            },
        )
        closure_cases["python_lambda"] = any(
            c.get("sink_kind") == "cmd_exec" and bool(c.get("closure_hops"))
            for c in (py_cl.get("chains") or ())
        )

        ts_cl = _build_taint_report_for_files(
            base / "cl_ts",
            {
                "async.ts": (
                    'import { exec } from "child_process";\n'
                    "export function runSink(cmd: string): void { exec(cmd); }\n"
                    "export async function viaPromise(cmd: string): Promise<void> {\n"
                    "    await Promise.resolve(cmd).then((val) => { runSink(val); });\n"
                    "}\n"
                ),
            },
        )
        closure_cases["ts_promise_async"] = any(
            c.get("sink_kind") == "cmd_exec" and bool(c.get("closure_hops"))
            for c in (ts_cl.get("chains") or ())
        )

        go_cl = _build_taint_report_for_files(
            base / "cl_go",
            {
                "go.mod": "module example.com/asyncgo\n\ngo 1.22\n",
                "worker.go": (
                    'package asyncgo\nimport "os/exec"\n'
                    'func runSink(cmd string) { _ = exec.Command("sh", "-c", cmd).Run() }\n'
                    "func HandleAsync(cmd string) { go func(c string) { runSink(c) }(cmd) }\n"
                ),
            },
        )
        closure_cases["go_goroutine"] = any(
            c.get("sink_kind") == "cmd_exec" and bool(c.get("closure_hops"))
            for c in (go_cl.get("chains") or ())
        )
        cl_hits = sum(1 for ok in closure_cases.values() if ok)
        cl_total = len(closure_cases)
        cl_recall = _ratio(cl_hits, cl_total)

        # 4. Z3 compound bypass + anchored allowlist unsat_guarded proof.
        bypass_res = prove_code_path_constraints(
            'def allow_query(x: str) -> bool:\n    return " " not in x and len(x) <= 24\n',
            "sql_injection",
            timeout_ms=1500,
        )
        unsat_res = prove_code_path_constraints(
            'import re\ndef valid_id(x: str) -> bool:\n    return bool(re.fullmatch(r"^[a-zA-Z0-9_]+$", x))\n',
            "sql_injection",
            timeout_ms=1500,
        )
        bypass_ok = bypass_res.status == "sat_bypass_proven" and bool(bypass_res.witness_input)
        unsat_ok = unsat_res.status == "unsat_guarded" and len(unsat_res.unsat_core) >= 1
        sym_accuracy = _ratio(int(bypass_ok) + int(unsat_ok), 2)

        # 5. ReDoS backtracking timing curve prover (no Docker required).
        redos_res = verify_redos_backtracking(
            r"^(a+)+$",
            pump="a",
            prefix="",
            suffix="!",
            lengths=(10, 14, 18, 22),
            per_length_timeout_s=0.8,
            total_timeout_s=8.0,
            use_docker=False,
        )
        tc = redos_res.timing_curve if isinstance(redos_res.timing_curve, dict) else {}
        redos_catastrophic = bool(redos_res.verified or tc.get("catastrophic"))
        raw_ratio = tc.get("growth_ratio")
        redos_growth_ratio = (
            round(float(raw_ratio), 3)
            if isinstance(raw_ratio, int | float) and not isinstance(raw_ratio, bool)
            else 0.0
        )

        # 6. Incremental CodeIndex cold vs warm speedup & cache hit ratio.
        inc_repo = base / "inc_repo"
        inc_cache = base / "inc_cache"
        inc_files = {
            f"pkg/mod_{i:02d}.py": (
                f"def func_{i}(x: int) -> int:\n"
                f"    val = x + {i}\n"
                f"    return val * 2\n"
            )
            for i in range(16)
        }
        _write_benchmark_files(inc_repo, inc_files)
        t_cold = time.perf_counter()
        with CodeIndex.open_incremental(inc_repo, cache_dir=inc_cache) as cold_idx:
            cold_stats = cold_idx.incremental_stats
        cold_ms = round(
            float(cold_stats.elapsed_ms if cold_stats else (time.perf_counter() - t_cold) * 1000.0),
            3,
        )
        t_warm = time.perf_counter()
        with CodeIndex.open_incremental(inc_repo, cache_dir=inc_cache) as warm_idx:
            warm_stats = warm_idx.incremental_stats
        warm_ms = round(
            float(warm_stats.elapsed_ms if warm_stats else (time.perf_counter() - t_warm) * 1000.0),
            3,
        )
        hit_ratio = round(float(warm_stats.cache_hit_ratio if warm_stats else 0.0), 4)
        reused_files = int(warm_stats.reused_files if warm_stats else 0)
        reparsed_files = int(warm_stats.reparsed_files if warm_stats else 0)
        inc_speedup = round(cold_ms / warm_ms, 3) if warm_ms > 0 else 0.0
        inc_passed = hit_ratio >= 0.99 and reparsed_files == 0 and reused_files == len(inc_files)

    checks: dict[str, dict[str, Any]] = {
        "field_sensitive_taint": {
            "passed": fs_passed,
            "positive_hit": fs_pos_hit,
            "sibling_negative_control_clean": fs_neg_clean,
        },
        "virtual_dispatch_di": {
            "passed": di_recall == 1.0,
            "cases": di_cases,
            "hits": di_hits,
            "total": di_total,
            "recall": di_recall,
        },
        "closure_async_taint": {
            "passed": cl_recall == 1.0,
            "cases": closure_cases,
            "hits": cl_hits,
            "total": cl_total,
            "recall": cl_recall,
        },
        "symbolic_prover": {
            "passed": bypass_ok and unsat_ok,
            "compound_bypass_status": bypass_res.status,
            "compound_bypass_solver": bypass_res.solver,
            "compound_bypass_witness_found": bool(bypass_res.witness_input),
            "anchored_allowlist_status": unsat_res.status,
            "anchored_allowlist_solver": unsat_res.solver,
            "unsat_core_size": len(unsat_res.unsat_core),
            "accuracy": sym_accuracy,
        },
        "redos_prover": {
            "passed": redos_catastrophic,
            "verified": bool(redos_res.verified),
            "catastrophic": bool(tc.get("catastrophic")),
            "growth_ratio": redos_growth_ratio,
            "timed_out_at": tc.get("timed_out_at"),
            "lengths": list(tc.get("lengths") or ()),
            "timings_ms": list(tc.get("timings_ms") or ()),
        },
        "incremental_index": {
            "passed": inc_passed,
            "total_files": len(inc_files),
            "reused_files": reused_files,
            "reparsed_files": reparsed_files,
            "cold_elapsed_ms": cold_ms,
            "warm_elapsed_ms": warm_ms,
            "hit_ratio": hit_ratio,
            "speedup": inc_speedup,
        },
    }
    checks_passed = sum(1 for c in checks.values() if bool(c["passed"]))
    checks_total = len(checks)

    return _sanitize_dict(
        {
            "version": "v31.0",
            "passed": checks_passed == checks_total,
            "checks": checks,
            "metrics": {
                "checks_passed": checks_passed,
                "checks_total": checks_total,
                "field_sensitive_positive_hit": fs_pos_hit,
                "sibling_negative_control_clean": fs_neg_clean,
                "dispatch_di_recall": di_recall,
                "closure_async_recall": cl_recall,
                "symbolic_accuracy": sym_accuracy,
                "redos_catastrophic_detected": redos_catastrophic,
                "redos_growth_ratio": redos_growth_ratio,
                "incremental_cold_ms": cold_ms,
                "incremental_warm_ms": warm_ms,
                "incremental_hit_ratio": hit_ratio,
                "incremental_speedup": inc_speedup,
            },
        }
    )


__all__ = [
    "_build_taint_report_for_files",
    "_write_benchmark_files",
    "run_v31_frontier_benchmark",
]
