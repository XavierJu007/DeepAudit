"""Full-stack multi-hop Web call-chain discovery, negative-control, and remediation benchmark.

Covers Java/Spring, Node/TS (NestJS, Express, Next.js), Python (Flask, FastAPI, Django),
Go (Gin, net/http), and PHP (Laravel, native) with both vulnerable chains and guarded controls.
"""

from __future__ import annotations

import json
from pathlib import Path

from app.services.audit_engine import AuditPipelineConfig, run_standalone_audit
from app.services.audit_engine.agents import prompts
from app.services.audit_engine.call_chain_engine import CallSupergraph
from app.services.audit_engine.grounding import ensure_remediation_and_diff
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.taint_flow_multilang import analyze_function_taint
from app.services.llm import LLMConfig, LLMProvider, LLMService


def _write(root: Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _trace_builtin_chains(repo: Path, max_hops: int = 8):
    with CodeIndex(repo) as index:
        index.build()
        graph = CallSupergraph.from_code_index(index)
        sinks = graph.discover_builtin_sinks()
        chains = graph.trace_multi_hop_chains((), sinks, max_hops=max_hops)
        summaries = graph.compute_compositional_summaries(chains) if chains else {}
        packets = [graph.build_call_chain_packet(c, summaries) for c in chains]
        return graph, sinks, chains, summaries, packets


def test_java_spring_5hop_spel_and_negative_controls(tmp_path: Path):
    repo = tmp_path / "spring_spel"
    _write(
        repo,
        "src/main/java/com/acme/EvalController.java",
        "package com.acme;\n"
        "public class EvalController {\n"
        "    private final EvalService svc;\n"
        "    public EvalController(EvalService injectedService) {\n"
        "        this.svc = injectedService;\n"
        "    }\n"
        "    @PostMapping(\"/eval\")\n"
        "    public Object evaluate(String expr) {\n"
        "        return this.svc.run(expr);\n"
        "    }\n"
        "}\n",
    )
    _write(
        repo,
        "src/main/java/com/acme/EvalService.java",
        "package com.acme;\n"
        "public class EvalService {\n"
        "    @Resource\n"
        "    private ExprEngine engine;\n"
        "    public Object run(String expr) {\n"
        "        return this.engine.evalExpr(expr);\n"
        "    }\n"
        "}\n",
    )
    _write(
        repo,
        "src/main/java/com/acme/ExprEngine.java",
        "package com.acme;\n"
        "public interface ExprEngine {\n"
        "    Object evalExpr(String expr);\n"
        "}\n",
    )
    _write(
        repo,
        "src/main/java/com/acme/SpelEngine.java",
        "package com.acme;\n"
        "public class SpelEngine implements ExprEngine {\n"
        "    public Object evalExpr(String expr) {\n"
        "        SpelExpressionParser parser = new SpelExpressionParser();\n"
        "        return parser.parseExpression(expr).getValue();\n"
        "    }\n"
        "}\n",
    )
    _graph, sinks, chains, _sums, packets = _trace_builtin_chains(repo)
    assert any(s["cwe_id"] == "CWE-1336" for s in sinks), sinks
    assert chains, "Expected Java Spring SpEL multi-hop chain"
    assert any(
        c.hop_count >= 3
        and "di_binding" in c.edge_kinds
        and {
            "src/main/java/com/acme/EvalController.java",
            "src/main/java/com/acme/EvalService.java",
            "src/main/java/com/acme/SpelEngine.java",
        }.issubset(c.files)
        for c in chains
    ), [(c.hop_count, c.edge_kinds, c.files) for c in chains]
    assert any(p["taint_connected"] for p in packets), packets

    # Negative controls: SimpleEvaluationContext & SafeConstructor
    safe_spel = analyze_function_taint(
        "java",
        "public Object evalExpr(String expr) {\n"
        "    SimpleEvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();\n"
        "    return parser.parseExpression(expr).getValue(ctx);\n"
        "}\n",
        ["expr"],
    )
    assert "SimpleEvaluationContext" in safe_spel.sanitizers
    assert not safe_spel.tainted_params_to_sink

    safe_yaml = analyze_function_taint(
        "java",
        "public Object parseYaml(String raw) {\n"
        "    Yaml yaml = new Yaml(new SafeConstructor());\n"
        "    return yaml.load(raw);\n"
        "}\n",
        ["raw"],
    )
    assert "SafeConstructor" in safe_yaml.sanitizers
    assert not safe_yaml.tainted_params_to_sink


def test_java_completable_future_jndi_chain(tmp_path: Path):
    repo = tmp_path / "spring_jndi"
    _write(
        repo,
        "src/main/java/com/acme/LookupController.java",
        "package com.acme;\n"
        "public class LookupController {\n"
        "    @GetMapping(\"/lookup\")\n"
        "    public void trigger(String name) {\n"
        "        CompletableFuture.supplyAsync(this::doLookup);\n"
        "    }\n"
        "    public Object doLookup(String name) {\n"
        "        InitialContext ctx = new InitialContext();\n"
        "        return ctx.lookup(name);\n"
        "    }\n"
        "}\n",
    )
    _graph, sinks, chains, _sums, _packets = _trace_builtin_chains(repo)
    assert any(s["cwe_id"] == "CWE-917" for s in sinks), sinks
    assert any("async_task" in c.edge_kinds for c in chains), [
        (c.hops, c.edge_kinds) for c in chains
    ]


def test_node_nestjs_express_nextjs_and_negative_control(tmp_path: Path):
    # NestJS with @UseGuards + Constructor DI -> ejs.render SSTI
    nest = tmp_path / "nest"
    _write(
        nest,
        "src/auth.guard.ts",
        "export class AuthGuard {\n"
        "  canActivate(): boolean { return true; }\n"
        "}\n",
    )
    _write(
        nest,
        "src/render.service.ts",
        "import ejs from 'ejs';\n"
        "export class RenderService {\n"
        "  renderPage(tpl: string): string {\n"
        "    return ejs.render(tpl, {});\n"
        "  }\n"
        "}\n",
    )
    _write(
        nest,
        "src/render.controller.ts",
        "import { AuthGuard } from './auth.guard';\n"
        "import { RenderService } from './render.service';\n"
        "@Controller('pages')\n"
        "@UseGuards(AuthGuard)\n"
        "export class RenderController {\n"
        "  constructor(private readonly renderer: RenderService) {}\n"
        "  @Post('preview')\n"
        "  preview(tpl: string): string {\n"
        "    return this.renderer.renderPage(tpl);\n"
        "  }\n"
        "}\n",
    )
    _g, sinks, chains, _s, packets = _trace_builtin_chains(nest)
    assert any(s["cwe_id"] == "CWE-1336" for s in sinks), sinks
    assert any(c.hop_count >= 2 for c in chains), [(c.hop_count, c.files) for c in chains]
    assert any(p["auth_guard_count"] >= 1 or p["guards_along_chain"] or "preview" in p["hops"][0]["symbol"] for p in packets)

    # Express named external handler + middleware edge + vm.runInNewContext
    expr = tmp_path / "express"
    _write(
        expr,
        "src/mw.ts",
        "export function authMw(req: any, res: any, next: any) { return next(); }\n",
    )
    _write(
        expr,
        "src/handlers.ts",
        "import vm from 'vm';\n"
        "export function runHandler(code: string) {\n"
        "  return vm.runInNewContext(code, {});\n"
        "}\n",
    )
    _write(
        expr,
        "src/routes.ts",
        "import { authMw } from './mw';\n"
        "import { runHandler } from './handlers';\n"
        "router.post('/run', authMw, runHandler);\n",
    )
    g_expr, s_expr, c_expr, _sum_e, _pkt_e = _trace_builtin_chains(expr)
    assert any(s["cwe_id"] == "CWE-94" for s in s_expr), s_expr
    assert any(sym.name == "runHandler" and sym.is_entrypoint for sym in g_expr.symbols.values())
    assert c_expr

    # Next.js App Router API route
    nextjs = tmp_path / "next"
    _write(
        nextjs,
        "src/lib/tmpl.ts",
        "import pug from 'pug';\n"
        "export function renderTpl(source: string) { return pug.render(source); }\n",
    )
    _write(
        nextjs,
        "app/api/render/route.ts",
        "import { renderTpl } from '../../../src/lib/tmpl';\n"
        "export async function POST(req: Request) {\n"
        "  const src = await req.text();\n"
        "  return renderTpl(src);\n"
        "}\n",
    )
    _gn, sn, cn, _sumn, _pktn = _trace_builtin_chains(nextjs)
    assert any(s["cwe_id"] == "CWE-1336" for s in sn), sn
    assert any(c.hop_count >= 2 and c.entrypoint_file.endswith("route.ts") for c in cn), cn

    # Negative control: execFile with constant non-shell binary
    safe_execfile = analyze_function_taint(
        "typescript",
        "function run(branch: string) { return child_process.execFile('git', ['status', branch]); }",
        ["branch"],
    )
    assert "constant_argv" in safe_execfile.sanitizers
    assert not safe_execfile.tainted_params_to_sink


def test_python_flask_fastapi_django_and_negative_control(tmp_path: Path):
    # Zero-param Flask request.args -> jinja2.Template
    py_taint = analyze_function_taint(
        "python",
        "def preview():\n"
        "    name = request.args.get('name')\n"
        "    return jinja2.Template(name).render()\n",
        [],
    )
    assert "request" in py_taint.tainted_params_to_sink

    # FastAPI BackgroundTasks -> yaml.unsafe_load
    fa = tmp_path / "fastapi"
    _write(
        fa,
        "tasks/loader.py",
        "import yaml\n"
        "def parse_yaml_job(raw: str):\n"
        "    return yaml.unsafe_load(raw)\n",
    )
    _write(
        fa,
        "api/app.py",
        "from fastapi import FastAPI, BackgroundTasks\n"
        "from tasks.loader import parse_yaml_job\n"
        "app = FastAPI()\n"
        "@app.post('/import')\n"
        "def import_cfg(raw: str, bg: BackgroundTasks):\n"
        "    bg.add_task(parse_yaml_job, raw)\n",
    )
    _gf, sf, cf, _sumf, _pktf = _trace_builtin_chains(fa)
    assert any(s["cwe_id"] == "CWE-502" for s in sf), sf
    assert any("async_task" in c.edge_kinds for c in cf), cf

    # Django urls.py -> view -> tarfile.extractall
    dj = tmp_path / "django"
    _write(
        dj,
        "app/views.py",
        "import tarfile\n"
        "def extract_archive(path: str):\n"
        "    tf = tarfile.open(path)\n"
        "    return tf.extractall('/tmp/out')\n",
    )
    _write(
        dj,
        "app/urls.py",
        "from django.urls import path\n"
        "from . import views\n"
        "urlpatterns = [path('unpack/', views.extract_archive)]\n",
    )
    gd, sd, cd, _sumd, _pktd = _trace_builtin_chains(dj)
    assert any(s["pattern_id"] == "ast-archive_extract" for s in sd), sd
    assert any(sym.name == "extract_archive" and sym.is_entrypoint for sym in gd.symbols.values())
    assert cd

    # Negative control: yaml.load with SafeLoader
    safe_yaml = analyze_function_taint(
        "python",
        "def safe_parse(raw: str):\n"
        "    return yaml.load(raw, Loader=yaml.SafeLoader)\n",
        ["raw"],
    )
    assert "SafeLoader" in safe_yaml.sanitizers
    assert not safe_yaml.tainted_params_to_sink


def test_go_gin_struct_di_5hop_and_negative_control(tmp_path: Path):
    repo = tmp_path / "go_gin"
    _write(
        repo,
        "runner/iface.go",
        "package runner\n"
        "type Runner interface {\n"
        "    Exec(ctx context.Context, cmd string) error\n"
        "}\n",
    )
    _write(
        repo,
        "runner/shell.go",
        "package runner\n"
        "type ShellRunner struct{}\n"
        "func (s *ShellRunner) Exec(ctx context.Context, cmd string) error {\n"
        "    return exec.CommandContext(ctx, \"sh\", \"-c\", cmd).Run()\n"
        "}\n",
    )
    _write(
        repo,
        "service/export.go",
        "package service\n"
        "import \"runner\"\n"
        "type ExportService struct {\n"
        "    r runner.Runner\n"
        "}\n"
        "func (e *ExportService) Export(ctx context.Context, cmd string) error {\n"
        "    return e.r.Exec(ctx, cmd)\n"
        "}\n",
    )
    _write(
        repo,
        "api/handler.go",
        "package api\n"
        "import \"service\"\n"
        "type Handler struct {\n"
        "    svc *service.ExportService\n"
        "}\n"
        "func (h *Handler) ExportRoute(ctx context.Context, cmd string) error {\n"
        "    return h.svc.Export(ctx, cmd)\n"
        "}\n"
        "func Setup(r *gin.Engine, h *Handler) {\n"
        "    r.POST(\"/export\", h.ExportRoute)\n"
        "}\n",
    )
    g, sinks, chains, _sums, _packets = _trace_builtin_chains(repo)
    assert any(s["cwe_id"] == "CWE-78" for s in sinks), sinks
    assert any(sym.name == "ExportRoute" and sym.is_entrypoint for sym in g.symbols.values())
    assert any(
        c.hop_count >= 3
        and {"api/handler.go", "service/export.go", "runner/shell.go"}.issubset(c.files)
        for c in chains
    ), [(c.hop_count, c.edge_kinds, c.files) for c in chains]

    # Negative control: exec.CommandContext with constant non-shell binary
    safe_go = analyze_function_taint(
        "go",
        "func Run(ctx context.Context, branch string) {\n"
        "    exec.CommandContext(ctx, \"git\", \"status\", branch)\n"
        "}\n",
        ["ctx", "branch"],
    )
    assert "constant_argv" in safe_go.sanitizers
    assert not safe_go.tainted_params_to_sink


def test_php_laravel_native_and_negative_control(tmp_path: Path):
    repo = tmp_path / "laravel"
    _write(
        repo,
        "app/Helpers/Runner.php",
        "<?php\n"
        "class Runner {\n"
        "    public function decode(string $raw) {\n"
        "        return unserialize($raw);\n"
        "    }\n"
        "}\n",
    )
    _write(
        repo,
        "app/Http/Controllers/ImportController.php",
        "<?php\n"
        "class ImportController {\n"
        "    private Runner $runner;\n"
        "    public function __construct(Runner $runner) {\n"
        "        $this->runner = $runner;\n"
        "    }\n"
        "    public function handle(string $raw) {\n"
        "        return $this->runner->decode($raw);\n"
        "    }\n"
        "}\n",
    )
    _write(
        repo,
        "routes/web.php",
        "<?php\n"
        "Route::post('/import', [ImportController::class, 'handle'])->middleware('auth');\n",
    )
    _write(
        repo,
        "public/legacy.php",
        "<?php\n"
        "function run_legacy() {\n"
        "    $cmd = $_POST['cmd'];\n"
        "    return shell_exec($cmd);\n"
        "}\n",
    )
    g, sinks, chains, _sums, _packets = _trace_builtin_chains(repo)
    assert any(s["cwe_id"] == "CWE-502" for s in sinks), sinks
    assert any(s["cwe_id"] == "CWE-78" for s in sinks), sinks
    assert any(sym.name == "handle" and sym.is_entrypoint for sym in g.symbols.values())
    assert any(sym.name == "run_legacy" and sym.is_entrypoint for sym in g.symbols.values())
    assert any(c.hop_count >= 2 for c in chains), [(c.hop_count, c.files) for c in chains]

    # PHP zero-param superglobal taint
    native_taint = analyze_function_taint(
        "php",
        "function run_legacy() {\n    $cmd = $_POST['cmd'];\n    return shell_exec($cmd);\n}\n",
        [],
    )
    assert "$_POST" in native_taint.tainted_params_to_sink

    # Negative control: unserialize with allowed_classes => false
    safe_php = analyze_function_taint(
        "php",
        "function safe_decode($raw) { return unserialize($raw, ['allowed_classes' => false]); }",
        ["$raw"],
    )
    assert "allowed_classes=false" in safe_php.sanitizers
    assert not safe_php.tainted_params_to_sink


class _ScriptedAuditLLM(LLMService):
    def __init__(self, respond):
        super().__init__()
        self._config = LLMConfig(LLMProvider.OPENAI, "unused", "gpt-4", max_tokens=256)
        self.respond = respond

    async def chat_completion_stream(self, messages, **options):
        system = messages[0]["content"]
        task = json.loads(messages[1]["content"])
        turn = sum(m["role"] == "assistant" for m in messages)
        actions = await self.respond(system, task, turn)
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
            "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30},
        }


async def test_e2e_standalone_audit_discovers_builtin_ssti_and_remediation(tmp_path: Path, monkeypatch):
    repo = tmp_path / "ssti_repo"
    monkeypatch.setenv("SHADOWLENS_SEMANTIC_CACHE_DIR", str(tmp_path / "semcache"))
    _write(
        repo,
        "api/views.py",
        "from fastapi import FastAPI\n"
        "from services.render import build_email\n"
        "app = FastAPI()\n"
        "@app.post('/preview')\n"
        "def preview(body: str):\n"
        "    return build_email(body)\n",
    )
    _write(
        repo,
        "services/render.py",
        "from jinja2 import Template\n"
        "def build_email(body: str):\n"
        "    return Template(body).render()\n",
    )

    saw_taint_connected_ssti = False

    async def respond(system, task, turn):
        nonlocal saw_taint_connected_ssti
        if system == prompts.ARCHITECT_SYSTEM_PROMPT:
            return [
                (
                    "submit_artifact",
                    {
                        "artifact_type": "architecture_plan",
                        "payload": {
                            "slices": [],
                            "defense_primitives": [],
                            "taint_spec": {},
                            "entry_points": [],
                            "summary": "Let call_chain engine wire builtin SSTI sinks.",
                        },
                    },
                )
            ]
        if system in prompts.HUNTER_SYSTEM_PROMPTS.values():
            pkts = (task.get("prefetch_packet") or {}).get("call_chain_packets") or []
            for p in pkts:
                if p.get("cwe_id") == "CWE-1336" and p.get("taint_connected") is True:
                    saw_taint_connected_ssti = True
            return [
                ("complete_slice", {"slice_id": task["slice"]["slice_id"], "summary": "Inspected."})
            ]
        return []

    cfg = AuditPipelineConfig(project_root=repo, audit_profile="standard", use_sandbox=False)
    result = await run_standalone_audit(cfg, _ScriptedAuditLLM(respond))
    assert result.status == "completed", (result.error, result.warnings)
    assert saw_taint_connected_ssti is True

    # Verify new defensive remediation templates for EN and ZH do not get hijacked by SQL hint.
    en_guide, en_diff = ensure_remediation_and_diff(
        "services/render.py", 3, 3, "    return Template(body).render()", "", "", "CWE-1336 template injection", output_language="en-US"
    )
    assert "template data variables" in en_guide and "parameterized" not in en_guide.lower()
    assert "@@" in en_diff

    zh_guide, _ = ensure_remediation_and_diff(
        "Eval.java", 4, 4, "parser.parseExpression(expr)", "", "", "CWE-917 SpEL expression injection", output_language="zh-CN"
    )
    assert "SimpleEvaluationContext" in zh_guide and "参数化查询" not in zh_guide
