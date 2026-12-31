#!/usr/bin/env python3
"""Generate a realistic multi-language microservice monorepo and benchmark Phase-0 + cache.

Run from repo root or backend/:
    PYTHONPATH="$PWD/backend" backend/.venv/bin/python scripts/benchmark_780k_monorepo.py
"""

from __future__ import annotations

import argparse
import json
import os
import resource
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Ensure backend package is importable when invoked as a standalone script.
_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.audit_engine.agents.slicer import RiskWeightedSlicer  # noqa: E402
from app.services.audit_engine.call_chain_engine import CallSupergraph  # noqa: E402
from app.services.audit_engine.intelligence.indexer import CodeIndex  # noqa: E402
from app.services.audit_engine.repo_snapshot import build_repo_snapshot  # noqa: E402
from app.services.audit_engine.scale_scheduler import prioritize_repo_files  # noqa: E402
from app.services.audit_engine.slice_semantic_cache import (  # noqa: E402
    SliceSemanticCache,
    compute_slice_semantic_key,
)

SERVICES: tuple[tuple[str, str, str], ...] = (
    ("gateway-py", "python", ".py"),
    ("auth-py", "python", ".py"),
    ("billing-py", "python", ".py"),
    ("orders-ts", "typescript", ".ts"),
    ("frontend-ts", "typescript", ".ts"),
    ("notify-js", "javascript", ".js"),
    ("catalog-js", "javascript", ".js"),
    ("ledger-java", "java", ".java"),
    ("account-java", "java", ".java"),
    ("search-go", "go", ".go"),
    ("ingest-go", "go", ".go"),
    ("portal-php", "php", ".php"),
    ("cms-php", "php", ".php"),
    ("crypto-rs", "rust", ".rs"),
    ("runtime-c", "c", ".c"),
    ("codec-cpp", "cpp", ".cpp"),
)

LAYERS: tuple[str, ...] = (
    "routes",
    "controllers",
    "services",
    "repositories",
    "dto",
    "middleware",
    "utils",
)


@dataclass(slots=True)
class GeneratedMonorepo:
    root: Path
    total_files: int
    total_loc: int
    language_counts: dict[str, int]
    planted_entry_files: list[str]
    comment_prefix: dict[str, str]
    all_files: list[str]


def _comment_prefix_for(rel_path: str) -> str:
    ext = Path(rel_path).suffix.lower()
    return "# " if ext in {".py", ".rb"} else "// "


def _pad_body(lines: list[str], target_lines: int, make_line) -> list[str]:
    idx = 0
    while len(lines) < target_lines:
        idx += 1
        lines.append(make_line(idx))
    return lines


def _gen_python(service: str, layer: str, idx: int, target_loc: int) -> str:
    pkg = service.replace("-", "_")
    lines = [
        f'"""Service {service} / {layer} module {idx}."""',
        "from __future__ import annotations",
        "from dataclasses import dataclass",
        "from typing import Any",
        f"from {pkg}.services.service_{idx % 8:03d} import execute_step_{idx % 8:03d}"
        if layer == "controllers"
        else f"import math as _math_{idx}",
        "",
        "@dataclass(slots=True)",
        f"class {layer.title()[:-1] if layer.endswith('s') else layer.title()}DTO_{idx}:",
        f'    service: str = "{service}"',
        f"    code: int = {idx}",
        '    tenant: str = "default"',
        "",
        f"def transform_{idx}(value: int, weight: int = 3) -> int:",
        f'    """Cross-service call hint: https://internal.local/{service}/v1/items."""',
        "    acc = value + weight",
    ]
    body_pad = max(12, (target_loc - 36) // 2)
    _pad_body(lines, len(lines) + body_pad, lambda k: f"    acc = (acc + ({k} * weight)) % 9973")
    lines.extend(
        [
            "    return acc",
            "",
            f"class {service.replace('-', '_').title().replace('_', '')}Handler_{idx}:",
            "    def __init__(self, endpoint: str = '/health') -> None:",
            "        self.endpoint = endpoint",
            f"        self.code = {idx}",
            "",
            "    def handle(self, payload: dict[str, Any]) -> dict[str, Any]:",
            "        base = int(payload.get('amount', 1))",
            f"        score = transform_{idx}(base, self.code + 1)",
        ]
    )
    tail = [
        "        return {",
        f'            "service": "{service}",',
        f'            "layer": "{layer}",',
        '            "score": score,',
        '            "ok": step_1 >= 0,',
        "        }",
        "",
        f"def route_entry_{idx}(payload: dict[str, Any]) -> dict[str, Any]:",
        f"    return {service.replace('-', '_').title().replace('_', '')}Handler_{idx}().handle(payload)",
    ]
    _pad_body(lines, target_loc - len(tail), lambda k: f"        step_{k} = (score + {k}) % 101")
    lines.extend(tail)
    return "\n".join(lines) + "\n"


def _gen_ts_or_js(service: str, layer: str, idx: int, target_loc: int, is_ts: bool) -> str:
    type_num = ": number" if is_ts else ""
    type_any = ": Record<string, unknown>" if is_ts else ""
    lines = [
        f"// Service {service} / {layer} module {idx}",
        f'import {{ computeCore{idx % 8} }} from "../services/service_{idx % 8:03d}";'
        if layer == "controllers"
        else f'export const SERVICE_ENDPOINT_{idx} = "/api/{service}/v1/items";',
        "",
        f"export function transform{idx}(value{type_num}, weight{type_num} = 3){type_num} {{",
        "  let acc = value + weight;",
    ]
    body_pad = max(12, (target_loc - 30) // 2)
    _pad_body(lines, len(lines) + body_pad, lambda k: f"  acc = (acc + ({k} * weight)) % 9973;")
    lines.extend(
        [
            "  return acc;",
            "}",
            "",
            f"export class Handler{idx} {{",
            f"  run(payload{type_any}) {{",
            "    const amount = Number(payload.amount || 1);",
            f"    const score = transform{idx}(amount, {idx + 1});",
        ]
    )
    tail = [
        f'    return {{ service: "{service}", layer: "{layer}", score, ok: v1 >= 0 }};',
        "  }",
        "}",
        "",
        f"export function handleRequest{idx}(req{type_any}) {{",
        f"  return new Handler{idx}().run(req);",
        "}",
    ]
    _pad_body(lines, target_loc - len(tail), lambda k: f"    const v{k} = (score + {k}) % 101;")
    lines.extend(tail)
    return "\n".join(lines) + "\n"


def _gen_java(service: str, layer: str, idx: int, target_loc: int) -> str:
    pkg = service.replace("-", ".")
    cls_name = f"Module{idx}"
    lines = [
        f"package com.shadowlens.{pkg}.{layer};",
        "",
        "import java.util.HashMap;",
        "import java.util.Map;",
        "",
        f"public class {cls_name} {{",
        f'    private static final String ENDPOINT = "/api/{service}/v1/items";',
        f"    private final int code = {idx};",
        "",
        "    public int transform(int value, int weight) {",
        "        int acc = value + weight;",
    ]
    body_pad = max(12, (target_loc - 28) // 2)
    _pad_body(
        lines, len(lines) + body_pad, lambda k: f"        acc = (acc + ({k} * weight)) % 9973;"
    )
    lines.extend(
        [
            "        return acc;",
            "    }",
            "",
            "    public Map<String, Object> handle(Map<String, Object> payload) {",
            "        int score = transform(payload.size(), code + 1);",
        ]
    )
    tail = [
        "        Map<String, Object> out = new HashMap<>();",
        '        out.put("endpoint", ENDPOINT);',
        '        out.put("score", score);',
        '        out.put("ok", v1 >= 0);',
        "        return out;",
        "    }",
        "}",
    ]
    _pad_body(lines, target_loc - len(tail), lambda k: f"        int v{k} = (score + {k}) % 101;")
    lines.extend(tail)
    return "\n".join(lines) + "\n"


def _gen_go(service: str, layer: str, idx: int, target_loc: int) -> str:
    lines = [
        f"package {layer}",
        "",
        'import "fmt"',
        "",
        f"type Service{idx} struct {{",
        "    Name string",
        "    Code int",
        "}",
        "",
        f"func Transform{idx}(value int, weight int) int {{",
        "    acc := value + weight",
    ]
    body_pad = max(12, (target_loc - 24) // 2)
    _pad_body(lines, len(lines) + body_pad, lambda k: f"    acc = (acc + ({k} * weight)) % 9973")
    lines.extend(
        [
            "    return acc",
            "}",
            "",
            f"func (s *Service{idx}) Handle(amount int) string {{",
            f"    score := Transform{idx}(amount, s.Code+1)",
        ]
    )
    tail = [
        f'    return fmt.Sprintf("{service}:%s:%d:%d", s.Name, score, m1)',
        "}",
    ]
    _pad_body(lines, target_loc - len(tail), lambda k: f"    m{k} := (score + {k}) % 101")
    lines.extend(tail)
    return "\n".join(lines) + "\n"


def _gen_php(service: str, layer: str, idx: int, target_loc: int) -> str:
    lines = [
        "<?php",
        f"namespace ShadowLens\\{service.replace('-', '_')}\\{layer};",
        "",
        f"class Handler{idx} {{",
        f'    private string $endpoint = "/api/{service}/v1/items";',
        "",
        "    public function transform(int $value, int $weight): int {",
        "        $acc = $value + $weight;",
    ]
    body_pad = max(12, (target_loc - 24) // 2)
    _pad_body(
        lines, len(lines) + body_pad, lambda k: f"        $acc = ($acc + ({k} * $weight)) % 9973;"
    )
    lines.extend(
        [
            "        return $acc;",
            "    }",
            "",
            "    public function handle(array $payload): array {",
            f"        $score = $this->transform(count($payload), {idx + 1});",
        ]
    )
    tail = [
        '        return ["endpoint" => $this->endpoint, "score" => $score, "ok" => $v1 >= 0];',
        "    }",
        "}",
    ]
    _pad_body(lines, target_loc - len(tail), lambda k: f"        $v{k} = ($score + {k}) % 101;")
    lines.extend(tail)
    return "\n".join(lines) + "\n"


def _gen_rust(service: str, layer: str, idx: int, target_loc: int) -> str:
    lines = [
        f"// Service {service} / {layer} module {idx}",
        f'pub const ENDPOINT_{idx}: &str = "/api/{service}/v1/items";',
        "",
        f"pub fn transform_{idx}(value: i64, weight: i64) -> i64 {{",
        "    let mut acc = value + weight;",
    ]
    body_pad = max(12, (target_loc - 20) // 2)
    _pad_body(lines, len(lines) + body_pad, lambda k: f"    acc = (acc + ({k} * weight)) % 9973;")
    lines.extend(
        [
            "    acc",
            "}",
            "",
            f"pub fn handle_{idx}(amount: i64) -> i64 {{",
            f"    let score = transform_{idx}(amount, {idx + 1});",
        ]
    )
    tail = ["    score", "}"]
    _pad_body(lines, target_loc - len(tail), lambda k: f"    let _m{k} = (score + {k}) % 101;")
    lines.extend(tail)
    return "\n".join(lines) + "\n"


def _gen_c_or_cpp(service: str, layer: str, idx: int, target_loc: int, is_cpp: bool) -> str:
    hdr = "#include <string>" if is_cpp else "#include <stddef.h>"
    lines = [
        f"// Service {service} / {layer} module {idx}",
        hdr,
        f"int transform_{idx}(int value, int weight) {{",
        "    int acc = value + weight;",
    ]
    body_pad = max(12, (target_loc - 18) // 2)
    _pad_body(lines, len(lines) + body_pad, lambda k: f"    acc = (acc + ({k} * weight)) % 9973;")
    lines.extend(
        [
            "    return acc;",
            "}",
            "",
            f"int handle_{idx}(int amount) {{",
            f"    int score = transform_{idx}(amount, {idx + 1});",
        ]
    )
    tail = ["    return score + (v1 >= 0 ? 1 : 0);", "}"]
    _pad_body(lines, target_loc - len(tail), lambda k: f"    int v{k} = (score + {k}) % 101;")
    lines.extend(tail)
    return "\n".join(lines) + "\n"


def _render_file(lang: str, service: str, layer: str, idx: int, target_loc: int) -> str:
    if lang == "python":
        return _gen_python(service, layer, idx, target_loc)
    if lang == "typescript":
        return _gen_ts_or_js(service, layer, idx, target_loc, is_ts=True)
    if lang == "javascript":
        return _gen_ts_or_js(service, layer, idx, target_loc, is_ts=False)
    if lang == "java":
        return _gen_java(service, layer, idx, target_loc)
    if lang == "go":
        return _gen_go(service, layer, idx, target_loc)
    if lang == "php":
        return _gen_php(service, layer, idx, target_loc)
    if lang == "rust":
        return _gen_rust(service, layer, idx, target_loc)
    return _gen_c_or_cpp(service, layer, idx, target_loc, is_cpp=(lang == "cpp"))


def _write_planted_chains(root: Path) -> tuple[list[str], int, int]:
    """Plant realistic multi-hop entrypoint -> service -> repository -> sink chains."""
    planted_files: dict[str, str] = {
        # Chain 1: Python 4-hop command execution chain
        "services/gateway-py/routes/admin_routes.py": (
            "from services.gateway_py.controllers.admin_controller import dispatch_diag\n\n"
            "def route_admin_diag(req):\n"
            "    return dispatch_diag(req['host'])\n"
        ),
        "services/gateway-py/controllers/admin_controller.py": (
            "from services.gateway_py.services.diag_service import run_diag_plan\n\n"
            "def dispatch_diag(host: str):\n"
            "    return run_diag_plan(host)\n"
        ),
        "services/gateway-py/services/diag_service.py": (
            "from services.gateway_py.repositories.shell_runner import exec_ping\n\n"
            "def run_diag_plan(host: str):\n"
            "    return exec_ping(host)\n"
        ),
        "services/gateway-py/repositories/shell_runner.py": (
            "import subprocess\n\n"
            "def exec_ping(target: str):\n"
            "    return subprocess.run(f'ping -c 1 {target}', shell=True, check=False)\n"
        ),
        # Chain 2: TypeScript 3-hop command exec chain
        "services/orders-ts/routes/export_routes.ts": (
            "import { startExport } from '../services/export_service';\n\n"
            "export function routeExportOrder(req: { fmt: string }) {\n"
            "  return startExport(req.fmt);\n"
            "}\n"
        ),
        "services/orders-ts/services/export_service.ts": (
            "import { invokeArchive } from '../repositories/archive_exec';\n\n"
            "export function startExport(fmt: string) {\n"
            "  return invokeArchive(fmt);\n"
            "}\n"
        ),
        "services/orders-ts/repositories/archive_exec.ts": (
            "import * as child_process from 'child_process';\n\n"
            "export function invokeArchive(fmt: string) {\n"
            "  return child_process.exec('tar -cf out.tar ' + fmt);\n"
            "}\n"
        ),
        # Chain 3: Java 3-hop Runtime.exec chain
        "services/ledger-java/controllers/ReportController.java": (
            "package com.shadowlens.ledger.controllers;\n\n"
            "import com.shadowlens.ledger.services.ReportService;\n\n"
            "public class ReportController {\n"
            "    private final ReportService svc = new ReportService();\n"
            "    public void handleReport(String arg) {\n"
            "        svc.generate(arg);\n"
            "    }\n"
            "}\n"
        ),
        "services/ledger-java/services/ReportService.java": (
            "package com.shadowlens.ledger.services;\n\n"
            "import com.shadowlens.ledger.repositories.ReportRunner;\n\n"
            "public class ReportService {\n"
            "    private final ReportRunner runner = new ReportRunner();\n"
            "    public void generate(String arg) {\n"
            "        runner.execTool(arg);\n"
            "    }\n"
            "}\n"
        ),
        "services/ledger-java/repositories/ReportRunner.java": (
            "package com.shadowlens.ledger.repositories;\n\n"
            "public class ReportRunner {\n"
            "    public void execTool(String arg) throws Exception {\n"
            "        Runtime.getRuntime().exec(arg);\n"
            "    }\n"
            "}\n"
        ),
        # Chain 4: Go 3-hop exec.Command chain
        "services/search-go/controllers/search_handler.go": (
            "package controllers\n\n"
            'import "search-go/services"\n\n'
            "func HandleSearchIndex(term string) error {\n"
            "    return services.RebuildIndex(term)\n"
            "}\n"
        ),
        "services/search-go/services/index_service.go": (
            "package services\n\n"
            'import "search-go/repositories"\n\n'
            "func RebuildIndex(term string) error {\n"
            "    return repositories.RunIndexer(term)\n"
            "}\n"
        ),
        "services/search-go/repositories/index_runner.go": (
            "package repositories\n\n"
            'import "os/exec"\n\n'
            "func RunIndexer(term string) error {\n"
            '    return exec.Command("sh", "-c", term).Run()\n'
            "}\n"
        ),
    }

    # Package aliases for Python import resolution.
    helper_inits = (
        "services/gateway_py/__init__.py",
        "services/gateway_py/controllers/__init__.py",
        "services/gateway_py/services/__init__.py",
        "services/gateway_py/repositories/__init__.py",
    )
    for rel in helper_inits:
        planted_files.setdefault(rel, "")

    # Mirror Python files under gateway_py so Resolver matches dotted imports cleanly.
    planted_files["services/gateway_py/routes/admin_routes.py"] = planted_files.pop(
        "services/gateway-py/routes/admin_routes.py"
    )
    planted_files["services/gateway_py/controllers/admin_controller.py"] = planted_files.pop(
        "services/gateway-py/controllers/admin_controller.py"
    )
    planted_files["services/gateway_py/services/diag_service.py"] = planted_files.pop(
        "services/gateway-py/services/diag_service.py"
    )
    planted_files["services/gateway_py/repositories/shell_runner.py"] = planted_files.pop(
        "services/gateway-py/repositories/shell_runner.py"
    )

    loc = 0
    for rel, content in planted_files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        loc += content.count("\n")

    entry_files = [
        "services/gateway_py/routes/admin_routes.py",
        "services/orders-ts/routes/export_routes.ts",
        "services/ledger-java/controllers/ReportController.java",
        "services/search-go/controllers/search_handler.go",
    ]
    return entry_files, len(planted_files), loc


def generate_monorepo(
    root: Path,
    *,
    target_files: int = 6500,
    target_loc: int = 780_000,
) -> GeneratedMonorepo:
    """Populate ``root`` with a synthetic multi-language microservice monorepo."""
    root.mkdir(parents=True, exist_ok=True)
    entry_files, planted_count, planted_loc = _write_planted_chains(root)

    remaining_files = max(1, target_files - planted_count)
    remaining_loc = max(remaining_files * 20, target_loc - planted_loc)
    loc_per_file = max(25, (remaining_loc + remaining_files - 1) // remaining_files)

    language_counts: dict[str, int] = {
        "python": 8,
        "typescript": 3,
        "javascript": 0,
        "java": 3,
        "go": 3,
        "php": 0,
        "rust": 0,
        "c": 0,
        "cpp": 0,
    }
    all_files: list[str] = list(entry_files)
    total_loc = planted_loc

    # Also emit minimal core files referenced by controller imports.
    for svc, lang, _ext in SERVICES:
        if lang in {"python", "typescript", "javascript"}:
            svc_dir = root / "services" / svc / "services"
            svc_dir.mkdir(parents=True, exist_ok=True)

    for i in range(remaining_files):
        svc, lang, ext = SERVICES[i % len(SERVICES)]
        layer = LAYERS[(i // len(SERVICES)) % len(LAYERS)]
        if lang == "java":
            filename = f"Module{i}{ext}"
        else:
            filename = f"module_{i:04d}{ext}"
        rel = f"services/{svc}/{layer}/{filename}"
        fpath = root / rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        content = _render_file(lang, svc, layer, i, loc_per_file)
        fpath.write_text(content, encoding="utf-8")
        total_loc += content.count("\n")
        language_counts[lang] = language_counts.get(lang, 0) + 1
        all_files.append(rel)

    return GeneratedMonorepo(
        root=root,
        total_files=planted_count + remaining_files,
        total_loc=total_loc,
        language_counts=language_counts,
        planted_entry_files=entry_files,
        comment_prefix={p: _comment_prefix_for(p) for p in all_files},
        all_files=all_files,
    )


def _peak_rss_mb() -> float:
    raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # macOS reports bytes; Linux reports kilobytes.
    bytes_val = raw if sys.platform == "darwin" else raw * 1024
    return round(bytes_val / (1024.0 * 1024.0), 2)


def _sqlite_size_bytes(db_path: Path) -> int:
    total = 0
    for suffix in ("", "-wal", "-shm", "-journal"):
        p = Path(f"{db_path}{suffix}")
        try:
            if p.is_file():
                total += p.stat().st_size
        except OSError:
            continue
    return total


def _build_slice_groups(repo_files: list[str], *, slice_size: int = 10) -> list[list[str]]:
    ordered = sorted(repo_files)
    return [ordered[i : i + slice_size] for i in range(0, len(ordered), slice_size)]


def run_benchmark(
    *,
    target_files: int = 6500,
    target_loc: int = 780_000,
    real_edits: int = 10,
    comment_edits: int = 20,
    max_supergraph_files: int | None = None,
) -> dict[str, Any]:
    """Generate the monorepo, execute cold + warm Phase-0 passes, and clean up temp storage."""
    tmp_root: Path | None = None
    result: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="shadowlens-780k-bench-") as tmp_root_str:
        tmp_root = Path(tmp_root_str)
        repo_dir = tmp_root / "monorepo"
        index_cache_dir = tmp_root / "index_cache"
        semantic_db = tmp_root / "slice_semantic_cache.sqlite3"

        t_gen = time.perf_counter()
        mono = generate_monorepo(repo_dir, target_files=target_files, target_loc=target_loc)
        gen_ms = round((time.perf_counter() - t_gen) * 1000.0, 2)

        # Cold snapshot
        t0 = time.perf_counter()
        snapshot = build_repo_snapshot(repo_dir, max_total_bytes=256 * 1024 * 1024)
        cold_snapshot_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        # Cold incremental CodeIndex + CallSupergraph + Scheduler/Slicer
        t1 = time.perf_counter()
        with CodeIndex.open_incremental(repo_dir, cache_dir=index_cache_dir) as cold_idx:
            cold_stats = cold_idx.incremental_stats
            cold_index_ms = cold_stats.elapsed_ms if cold_stats else 0.0
            cold_index_wall_ms = round((time.perf_counter() - t1) * 1000.0, 2)
            index_db_path = Path(cold_stats.db_path) if cold_stats else Path()

            sg_limit = max_supergraph_files or max(1500, mono.total_files + 100)
            t2 = time.perf_counter()
            supergraph = CallSupergraph.from_code_index(cold_idx, max_files=sg_limit)
            cold_supergraph_ms = round((time.perf_counter() - t2) * 1000.0, 2)

            sinks = supergraph.discover_builtin_sinks(max_sinks=120)
            entry_specs = [{"file_path": p, "line": 1} for p in mono.planted_entry_files]
            chains = supergraph.trace_multi_hop_chains(
                entry_specs, sinks, max_hops=8, max_chains=60
            )
            planted_chains_found = len(chains)

            prioritized = prioritize_repo_files(
                list(snapshot.file_texts.keys()),
                route_files=mono.planted_entry_files,
                max_files=min(len(snapshot.file_texts), 500),
            )
            slicer = RiskWeightedSlicer("standard")
            planned_slices = slicer.plan(cold_idx, (), call_chains=chains)
        cold_total_index_ms = max(cold_index_ms, cold_index_wall_ms)

        # Populate SliceSemanticCache across deterministic slices covering the entire repo
        ruleset_digest = "v32-ruleset-sha"
        model_id = "hunter-deep-v1"
        prompt_digest = "prompt-v32"

        # Choose disjoint real-edit and comment-only files from non-entry source files
        candidates = [
            p
            for p in sorted(snapshot.file_texts)
            if p not in set(mono.planted_entry_files)
            and p.endswith((".py", ".ts", ".js", ".java", ".go", ".php", ".rs", ".c", ".cpp"))
        ]
        real_edit_files = candidates[:real_edits]
        comment_edit_files = candidates[real_edits : real_edits + comment_edits]

        # Ensure every edited file sits in its own tracked slice for exact reuse/invalidation counts
        tracked_slice_files = real_edit_files + comment_edit_files
        remaining_repo_files = [p for p in snapshot.file_texts if p not in set(tracked_slice_files)]
        slice_groups = [[p] for p in tracked_slice_files] + _build_slice_groups(
            remaining_repo_files, slice_size=10
        )

        with SliceSemanticCache(db_path=semantic_db) as sem_cache:
            for idx_s, s_files in enumerate(slice_groups):
                key = compute_slice_semantic_key(
                    s_files,
                    snapshot.file_texts,
                    callee_signatures="sig-v1",
                    ruleset_digest=ruleset_digest,
                    model_id=model_id,
                    prompt_digest=prompt_digest,
                )
                sem_cache.put(
                    key,
                    [{"slice_idx": idx_s, "files": len(s_files), "findings": 0}],
                    metadata={"files": s_files},
                )

            # Mutate files for warm pass: real code edits + comment-only edits
            for p in real_edit_files:
                fpath = repo_dir / p
                ext = fpath.suffix.lower()
                if ext == ".py":
                    addition = "\ndef real_delta_change(x):\n    return x + 42\n"
                elif ext == ".java":
                    content = fpath.read_text(encoding="utf-8")
                    pos = content.rfind("}")
                    fpath.write_text(
                        content[:pos] + "    public int realDelta(int x) { return x + 42; }\n}\n",
                        encoding="utf-8",
                    )
                    continue
                elif ext == ".php":
                    addition = "\n// php marker\nfunction real_delta_fn($x) { return $x + 42; }\n"
                elif ext == ".rs":
                    addition = "\npub fn real_delta_fn(x: i64) -> i64 { x + 42 }\n"
                elif ext == ".go":
                    addition = "\nfunc RealDelta(x int) int { return x + 42 }\n"
                else:
                    addition = "\nexport function realDelta(x) { return x + 42; }\n"
                    if ext in {".c", ".cpp"}:
                        addition = "\nint real_delta_fn(int x) { return x + 42; }\n"
                fpath.write_text(fpath.read_text(encoding="utf-8") + addition, encoding="utf-8")

            for p in comment_edit_files:
                fpath = repo_dir / p
                prefix = _comment_prefix_for(p)
                fpath.write_text(
                    f"{prefix}comment-only benchmark update\n"
                    + fpath.read_text(encoding="utf-8")
                    + f"{prefix}trailing comment-only edit\n",
                    encoding="utf-8",
                )

            # Warm CodeIndex incremental refresh
            t3 = time.perf_counter()
            with CodeIndex.open_incremental(repo_dir, cache_dir=index_cache_dir) as warm_idx:
                warm_stats = warm_idx.incremental_stats
                warm_index_ms = warm_stats.elapsed_ms if warm_stats else 0.0
                warm_reused = warm_stats.reused_files if warm_stats else 0
                warm_reparsed = warm_stats.reparsed_files if warm_stats else 0
            warm_index_wall_ms = round((time.perf_counter() - t3) * 1000.0, 2)

            # Refresh only modified files in-memory for warm semantic cache probe
            warm_texts = dict(snapshot.file_texts)
            for p in real_edit_files + comment_edit_files:
                warm_texts[p] = (repo_dir / p).read_text(encoding="utf-8", errors="replace")

            comment_only_reused = 0
            real_edit_invalidated = 0
            total_warm_hits = 0
            total_warm_slices = len(slice_groups)
            reused_bytes = 0
            total_slice_bytes = 0

            real_set = set(real_edit_files)
            comment_set = set(comment_edit_files)
            for s_files in slice_groups:
                s_bytes = sum(len(warm_texts.get(f, "").encode("utf-8")) for f in s_files)
                total_slice_bytes += s_bytes
                key = compute_slice_semantic_key(
                    s_files,
                    warm_texts,
                    callee_signatures="sig-v1",
                    ruleset_digest=ruleset_digest,
                    model_id=model_id,
                    prompt_digest=prompt_digest,
                )
                hit = sem_cache.get(key) is not None
                if hit:
                    total_warm_hits += 1
                    reused_bytes += s_bytes
                if len(s_files) == 1:
                    only = s_files[0]
                    if only in comment_set and hit:
                        comment_only_reused += 1
                    elif only in real_set and not hit:
                        real_edit_invalidated += 1

            sem_stats = sem_cache.stats()

        index_db_bytes = _sqlite_size_bytes(index_db_path) if index_db_path.name else 0
        sem_db_bytes = _sqlite_size_bytes(semantic_db)
        total_sqlite_mb = round((index_db_bytes + sem_db_bytes) / (1024.0 * 1024.0), 2)
        warm_speedup = round(cold_total_index_ms / max(warm_index_ms, 0.01), 2)
        hit_ratio = round(total_warm_hits / total_warm_slices, 4) if total_warm_slices else 0.0
        token_savings_pct = (
            round((reused_bytes / total_slice_bytes) * 100.0, 2) if total_slice_bytes else 0.0
        )

        result = {
            "total_files": mono.total_files,
            "total_loc": mono.total_loc,
            "snapshot_files": snapshot.file_count,
            "snapshot_mb": round(snapshot.total_bytes / (1024.0 * 1024.0), 2),
            "language_counts": mono.language_counts,
            "generate_ms": gen_ms,
            "cold_snapshot_ms": cold_snapshot_ms,
            "cold_index_ms": cold_index_ms,
            "cold_index_wall_ms": cold_index_wall_ms,
            "cold_supergraph_ms": cold_supergraph_ms,
            "warm_index_ms": warm_index_ms,
            "warm_index_wall_ms": warm_index_wall_ms,
            "warm_reused_files": warm_reused,
            "warm_reparsed_files": warm_reparsed,
            "warm_speedup": warm_speedup,
            "peak_rss_mb": _peak_rss_mb(),
            "sqlite_cache_mb": total_sqlite_mb,
            "index_sqlite_mb": round(index_db_bytes / (1024.0 * 1024.0), 2),
            "semantic_sqlite_mb": round(sem_db_bytes / (1024.0 * 1024.0), 2),
            "semantic_cache_hit_ratio": hit_ratio,
            "semantic_cache_entries": sem_stats["entries"],
            "comment_only_reused": comment_only_reused,
            "comment_only_total": len(comment_edit_files),
            "real_edit_invalidated": real_edit_invalidated,
            "real_edit_total": len(real_edit_files),
            "planted_chains_found": planted_chains_found,
            "builtin_sinks_found": len(sinks),
            "prioritized_files_count": len(prioritized),
            "planned_slices_count": len(planned_slices),
            "supergraph_symbols": len(supergraph.symbols),
            "supergraph_edges": sum(len(v) for v in supergraph.out_edges.values()),
            "estimated_token_savings_pct": token_savings_pct,
        }

    result["temp_dir_cleaned"] = tmp_root is not None and not tmp_root.exists()
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-files", type=int, default=6500)
    parser.add_argument("--target-loc", type=int, default=780_000)
    parser.add_argument("--real-edits", type=int, default=10)
    parser.add_argument("--comment-edits", type=int, default=20)
    parser.add_argument("--max-supergraph-files", type=int, default=None)
    args = parser.parse_args(argv)

    os.environ.setdefault("PYTHONHASHSEED", "0")
    result = run_benchmark(
        target_files=args.target_files,
        target_loc=args.target_loc,
        real_edits=args.real_edits,
        comment_edits=args.comment_edits,
        max_supergraph_files=args.max_supergraph_files,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
