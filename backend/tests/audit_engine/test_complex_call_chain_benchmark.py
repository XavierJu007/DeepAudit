"""7-hop cross-directory call-chain benchmark, polymorphism, guarded control, and cache reuse."""

from __future__ import annotations

import json
from pathlib import Path

from app.services.audit_engine import AuditPipelineConfig, run_standalone_audit
from app.services.audit_engine.agents import prompts
from app.services.audit_engine.agents.slicer import RiskWeightedSlicer
from app.services.audit_engine.call_chain_engine import CallSupergraph
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.semantic_cache import SemanticCache
from app.services.llm import LLMConfig, LLMProvider, LLMService


def _write(root: Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _build_7hop_python_repo(root: Path, *, guarded: bool = False) -> None:
    if guarded:
        sink_body = (
            "import subprocess\n"
            "import shlex\n"
            "def run_cmd(cmd: str):\n"
            "    args = shlex.split(cmd)\n"
            "    return subprocess.Popen(args, shell=False)\n"
        )
        auth_body = (
            "from services.export_service import ExportService\n"
            "def auth_dispatch(user_role: str, fmt: str, svc: ExportService):\n"
            "    if user_role != 'admin':\n"
            "        raise PermissionError('Forbidden')\n"
            "    return svc.export_report(fmt)\n"
        )
    else:
        sink_body = (
            "import subprocess\n"
            "def run_cmd(cmd: str):\n"
            "    return subprocess.Popen(cmd, shell=True)\n"
        )
        auth_body = (
            "from services.export_service import ExportService\n"
            "def auth_dispatch(user_role: str, fmt: str, svc: ExportService):\n"
            "    return svc.export_report(fmt)\n"
        )

    _write(
        root,
        "api/routes.py",
        "from fastapi import FastAPI\n"
        "from middleware.auth import auth_dispatch\n"
        "from adapters.pdf_exporter import PdfExporter\n"
        "from services.export_service import ExportService\n"
        "app = FastAPI()\n"
        "@app.get('/export')\n"
        "def export_endpoint(fmt: str, user_role: str = 'guest'):\n"
        "    svc = ExportService(PdfExporter())\n"
        "    return auth_dispatch(user_role, fmt, svc)\n",
    )
    _write(root, "middleware/auth.py", auth_body)
    _write(
        root,
        "services/export_service.py",
        "from domain.interfaces import Exporter\n"
        "class ExportService:\n"
        "    def __init__(self, exporter: Exporter):\n"
        "        self.exporter: Exporter = exporter\n"
        "    def export_report(self, fmt: str):\n"
        "        return self.exporter.render(fmt)\n",
    )
    _write(
        root,
        "domain/interfaces.py",
        "from abc import ABC, abstractmethod\n"
        "class Exporter(ABC):\n"
        "    @abstractmethod\n"
        "    def render(self, fmt: str):\n"
        "        raise NotImplementedError\n",
    )
    _write(
        root,
        "adapters/pdf_exporter.py",
        "from domain.interfaces import Exporter\n"
        "from utils.template_helper import build_cmd\n"
        "class PdfExporter(Exporter):\n"
        "    def render(self, fmt: str):\n"
        "        return build_cmd(fmt)\n",
    )
    _write(
        root,
        "utils/template_helper.py",
        "from infra.shell_runner import run_cmd\n"
        "def build_cmd(fmt: str):\n"
        "    cmd = f'wkhtmltopdf --format {fmt} input.html out.pdf'\n"
        "    return run_cmd(cmd)\n",
    )
    _write(root, "infra/shell_runner.py", sink_body)


class _BenchmarkLLM(LLMService):
    def __init__(self, respond):
        super().__init__()
        self._config = LLMConfig(LLMProvider.OPENAI, "unused", "gpt-4", max_tokens=256)
        self.respond = respond
        self.requests: list[tuple[str, dict, int]] = []

    async def chat_completion_stream(self, messages, **options):
        system = messages[0]["content"]
        task = json.loads(messages[1]["content"])
        turn = sum(m["role"] == "assistant" for m in messages)
        self.requests.append((system, task, turn))
        actions = await self.respond(system, task, turn, messages)
        calls = [
            {
                "id": f"call-{turn}-{i}",
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(args)},
            }
            for i, (name, args) in enumerate(actions)
        ]
        yield {
            "type": "done",
            "content": "",
            "tool_calls": calls,
            "finish_reason": "tool_calls",
            "usage": {"prompt_tokens": 30, "completion_tokens": 15, "total_tokens": 45},
        }


def _submit(kind: str, **payload):
    if kind == "candidate_finding":
        return "submit_candidate_finding", payload
    if kind == "slice_complete":
        return "complete_slice", payload
    return "submit_artifact", {"artifact_type": kind, "payload": payload}


def test_7hop_python_supergraph_di_abc_and_summary_cache(tmp_path: Path):
    repo = tmp_path / "repo"
    _build_7hop_python_repo(repo, guarded=False)
    cache = SemanticCache(db_path=tmp_path / "semcache.sqlite")

    with CodeIndex(repo) as index:
        index.build()
        graph = CallSupergraph.from_code_index(index)
        entrypoints = [{"file_path": "api/routes.py", "line": 7, "symbol": "export_endpoint"}]
        sinks = [
            {
                "file_path": "infra/shell_runner.py",
                "line": 3,
                "pattern_id": "py-subprocess-shell",
                "cwe_id": "CWE-78",
                "severity": "critical",
            }
        ]
        chains = graph.trace_multi_hop_chains(entrypoints, sinks, max_hops=10)
        assert chains, "Expected 7-hop chain across ABC + DI + middleware"
        chain = chains[0]
        assert chain.hop_count == 7, chain.hops
        assert set(chain.files) == {
            "api/routes.py",
            "middleware/auth.py",
            "services/export_service.py",
            "domain/interfaces.py",
            "adapters/pdf_exporter.py",
            "utils/template_helper.py",
            "infra/shell_runner.py",
        }
        assert "di_binding" in chain.edge_kinds
        assert "polymorphic_impl" in chain.edge_kinds

        # Verify Slicer emits a P0 call_chain slice bundling the cross-dir chain.
        slicer = RiskWeightedSlicer("standard")
        slices = slicer.plan(index, [], [], call_chains=chains)
        cc_slices = [s for s in slices if s.slice_type == "call_chain"]
        assert len(cc_slices) == 1
        assert cc_slices[0].priority == "P0"
        assert set(chain.files).issubset(cc_slices[0].target_files)

    # Mark an ambiguous bridge node to prove Tier-2 LLM summarizer runs once and caches.
    llm_calls = 0

    def fake_summarizer(symbol, source, callee_summaries):
        nonlocal llm_calls
        llm_calls += 1
        return {"sinks_reached": ["cmd_exec"], "tainted_params_to_sink": ["fmt"]}

    # Add a dynamic dispatch trigger in utils/template_helper.py for ambiguous_bridge testing.
    _write(
        repo,
        "utils/template_helper.py",
        "import importlib\n"
        "from infra.shell_runner import run_cmd\n"
        "def build_cmd(fmt: str):\n"
        "    fn = getattr(importlib, 'import_module', None)\n"
        "    cmd = f'wkhtmltopdf --format {fmt} input.html out.pdf'\n"
        "    return run_cmd(cmd)\n",
    )
    with CodeIndex(repo) as index:
        index.build()
        graph2 = CallSupergraph.from_code_index(index)
        chains2 = graph2.trace_multi_hop_chains(entrypoints, sinks, max_hops=10)
        assert chains2 and chains2[0].hop_count == 7
        sums1 = graph2.compute_compositional_summaries(
            chains2,
            semantic_cache=cache,
            project_key="bench7",
            llm_summarizer=fake_summarizer,
        )
        first_calls = llm_calls
        assert first_calls == 1
        assert any(r.tier == "llm" for r in sums1.values())
        # Second run with same code must hit SemanticCache with 0 LLM calls.
        sums2 = graph2.compute_compositional_summaries(
            chains2,
            semantic_cache=cache,
            project_key="bench7",
            llm_summarizer=fake_summarizer,
        )
        assert llm_calls == first_calls
        assert {k: v.tier for k, v in sums2.items()} == {k: v.tier for k, v in sums1.items()}


def test_7hop_guarded_negative_control_surfaces_guards(tmp_path: Path):
    repo = tmp_path / "guarded"
    _build_7hop_python_repo(repo, guarded=True)
    with CodeIndex(repo) as index:
        index.build()
        graph = CallSupergraph.from_code_index(index)
        chains = graph.trace_multi_hop_chains(
            [{"file_path": "api/routes.py", "line": 7, "symbol": "export_endpoint"}],
            [
                {
                    "file_path": "infra/shell_runner.py",
                    "line": 5,
                    "pattern_id": "subprocess",
                    "cwe_id": "CWE-78",
                    "severity": "medium",
                }
            ],
            max_hops=10,
        )
        assert chains and chains[0].hop_count == 7
        guard_kinds = {g["kind"] for g in chains[0].guards_along_chain}
        assert "auth_check" in guard_kinds
        assert "sanitizer" in guard_kinds
        summaries = graph.compute_compositional_summaries(chains)
        assert any(s.auth_checks for s in summaries.values())
        assert any(s.sanitizers for s in summaries.values())


def test_typescript_and_go_polymorphic_resolution(tmp_path: Path):
    _write(
        tmp_path,
        "ts/iface.ts",
        "export interface Runner {\n  execTask(cmd: string): void;\n}\n",
    )
    _write(
        tmp_path,
        "ts/impl.ts",
        "import { Runner } from './iface';\n"
        "export class ShellRunner implements Runner {\n"
        "  execTask(cmd: string): void {\n"
        "    return;\n"
        "  }\n"
        "}\n",
    )
    _write(
        tmp_path,
        "go/iface.go",
        "package demo\ntype Store interface {\n    FetchRecord(id string) string\n}\n",
    )
    _write(
        tmp_path,
        "go/impl.go",
        "package demo\n"
        "type SqlStore struct{}\n"
        "func (s *SqlStore) FetchRecord(id string) string {\n"
        "    return id\n"
        "}\n",
    )
    with CodeIndex(tmp_path) as index:
        index.build()
        graph = CallSupergraph.from_code_index(index)
        ts_trace = graph.trace_symbol("execTask", "ts/iface.ts", direction="outgoing", max_hops=3)
        assert "polymorphic_impl" in ts_trace["edge_kinds"]
        assert any(n["file_path"] == "ts/impl.ts" for n in ts_trace["nodes"])

        go_trace = graph.trace_symbol(
            "FetchRecord", "go/iface.go", direction="outgoing", max_hops=3
        )
        assert "polymorphic_impl" in go_trace["edge_kinds"]
        assert any(n["file_path"] == "go/impl.go" for n in go_trace["nodes"])


async def test_run_standalone_audit_detects_7hop_rce_with_prefetch(tmp_path: Path, monkeypatch):
    repo = tmp_path / "bench_repo"
    _build_7hop_python_repo(repo, guarded=False)
    monkeypatch.setenv("SHADOWLENS_SEMANTIC_CACHE_DIR", str(tmp_path / "semcache"))

    saw_call_chain_slice = False
    saw_7hop_prefetch = False

    async def script(system, task, turn, messages):
        nonlocal saw_call_chain_slice, saw_7hop_prefetch
        if system == prompts.ARCHITECT_SYSTEM_PROMPT:
            # Architect deliberately proposes NO combined slice so Slicer synthesizes call_chain.
            return [
                _submit(
                    "architecture_plan",
                    slices=[],
                    defense_primitives=[],
                    taint_spec={},
                    entry_points=[],
                    summary="No manual merge.",
                )
            ]
        if system == prompts.HUNTER_SYSTEM_PROMPTS["call_chain"]:
            saw_call_chain_slice = True
            prefetch = task.get("prefetch_packet") or {}
            packets = prefetch.get("call_chain_packets") or []
            if packets and packets[0]["hop_count"] == 7 and len(packets[0]["hops"]) == 7:
                saw_7hop_prefetch = True
            sid = task["slice"]["slice_id"]
            return [
                _submit(
                    "candidate_finding",
                    finding_id="rce-7hop",
                    slice_id=sid,
                    title="7-hop Command Injection via PdfExporter",
                    vulnerability_type="command_injection",
                    cwe_id="CWE-78",
                    severity="critical",
                    file_path="infra/shell_runner.py",
                    line_start=3,
                    line_end=3,
                    symbol_name="run_cmd",
                    summary="User fmt flows across 7 hops through ABC+DI into subprocess.Popen(..., shell=True).",
                    evidence_chain=[
                        {
                            "step": 1,
                            "role": "source",
                            "file_path": "api/routes.py",
                            "line_start": 7,
                            "line_end": 7,
                            "symbol": "export_endpoint",
                            "code_snippet": "def export_endpoint(fmt: str, user_role: str = 'guest'):",
                            "explanation": "HTTP param.",
                        },
                        {
                            "step": 2,
                            "role": "propagator",
                            "file_path": "middleware/auth.py",
                            "line_start": 3,
                            "line_end": 3,
                            "symbol": "auth_dispatch",
                            "code_snippet": "    return svc.export_report(fmt)",
                            "explanation": "Forwards fmt.",
                        },
                        {
                            "step": 3,
                            "role": "propagator",
                            "file_path": "services/export_service.py",
                            "line_start": 6,
                            "line_end": 6,
                            "symbol": "ExportService.export_report",
                            "code_snippet": "        return self.exporter.render(fmt)",
                            "explanation": "DI dispatch.",
                        },
                        {
                            "step": 4,
                            "role": "propagator",
                            "file_path": "adapters/pdf_exporter.py",
                            "line_start": 5,
                            "line_end": 5,
                            "symbol": "PdfExporter.render",
                            "code_snippet": "        return build_cmd(fmt)",
                            "explanation": "ABC impl.",
                        },
                        {
                            "step": 5,
                            "role": "propagator",
                            "file_path": "utils/template_helper.py",
                            "line_start": 3,
                            "line_end": 3,
                            "symbol": "build_cmd",
                            "code_snippet": "    cmd = f'wkhtmltopdf --format {fmt} input.html out.pdf'",
                            "explanation": "Formats cmd.",
                        },
                        {
                            "step": 6,
                            "role": "sink",
                            "file_path": "infra/shell_runner.py",
                            "line_start": 3,
                            "line_end": 3,
                            "symbol": "run_cmd",
                            "code_snippet": "    return subprocess.Popen(cmd, shell=True)",
                            "explanation": "Shell RCE sink.",
                        },
                    ],
                ),
                _submit("slice_complete", slice_id=sid, summary="Reported 7-hop RCE."),
            ]
        if system in prompts.HUNTER_SYSTEM_PROMPTS.values():
            return [
                _submit("slice_complete", slice_id=task["slice"]["slice_id"], summary="Checked.")
            ]
        if system == prompts.CRITIC_SYSTEM_PROMPT:
            return [
                _submit(
                    "critic_review",
                    finding_id=task["finding_ids"][0],
                    verdict="accepted",
                    confidence=0.99,
                    reasoning="Verified 7-hop path to shell=True.",
                )
            ]
        return [
            _submit(
                "verification_record",
                finding_id=task["finding_ids"][0],
                verification_tier="tier_c_static",
                verification_status="confirmed",
                remediation_guide="Use list args with shell=False.",
                fix_diff="@@ -3 +3 @@\n-    return subprocess.Popen(cmd, shell=True)\n+    return subprocess.Popen(cmd.split(), shell=False)",
            )
        ]

    config = AuditPipelineConfig(project_root=repo, audit_profile="standard", use_sandbox=False)
    result = await run_standalone_audit(config, _BenchmarkLLM(script))
    assert result.status == "completed", (result.error, result.warnings)
    assert saw_call_chain_slice is True
    assert saw_7hop_prefetch is True
    assert result.repo_stats["call_chains"][0]["hop_count"] == 7
    assert any(s.slice_type == "call_chain" and s.priority == "P0" for s in result.slices)
    assert result.coverage.findings_confirmed == 1
