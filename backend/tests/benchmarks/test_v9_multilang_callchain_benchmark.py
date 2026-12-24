"""22-case multi-directory 5-10 hop v9 benchmark across all 7 language families.

Validates:
- 15 vulnerable multi-hop chains + 7 guarded negative controls across:
  Python, TypeScript, Java, Go, PHP, C/C++, and Rust
- Real CallSupergraph indexing, multi-hop tracing, and compositional summaries
- Real analyze_function_taint taint propagation, guard/sanitizer killing, and unsafe constructs
- Real scan_code_with_offline_db AST + regex sink detection
- Real scan_iac_and_secrets across Dockerfile/compose/K8s/GHA/Terraform + redacted secrets
- Real build_recon_model integration with zero raw secret or host-path leakage
- Total indexing + tracing runtime < 5.0s across all 22 fixtures
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.services.audit_engine.call_chain_engine import CallSupergraph
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.recon_model import build_recon_model
from app.services.audit_engine.taint_flow_multilang import analyze_function_taint
from app.services.audit_engine.vuln_db import (
    OfflineVulnDbStore,
    scan_code_with_offline_db,
)
from app.services.audit_engine.vuln_db.iac_secrets import scan_iac_and_secrets


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


@dataclass(frozen=True)
class BenchmarkCase:
    case_id: str
    family: str
    language: str
    is_vulnerable: bool
    expected_min_hops: int
    files: dict[str, str]
    entrypoint: dict[str, Any]
    sink: dict[str, Any]
    sink_source: str
    sink_params: list[str]
    expected_edge_kinds: tuple[str, ...] = ()
    expected_guard_kinds: tuple[str, ...] = ()
    expected_sanitizers: tuple[str, ...] = ()
    expected_unsafe: tuple[str, ...] = ()
    expected_cwe: str | None = None
    extra_check: Callable[[CallSupergraph, dict[str, Any]], tuple[bool, str]] | None = None
    extra_notes: tuple[str, ...] = field(default_factory=tuple)


def _check_edge_present(
    graph: CallSupergraph,
    src_symbol: str,
    src_file: str,
    edge_kind: str,
    dst_file: str | None = None,
) -> tuple[bool, str]:
    trace = graph.trace_symbol(src_symbol, src_file, direction="outgoing", max_hops=4)
    if edge_kind not in trace["edge_kinds"]:
        return (
            False,
            f"expected edge_kind={edge_kind!r} from {src_file}:{src_symbol}, got {trace['edge_kinds']}",
        )
    if dst_file is not None and not any(n["file_path"] == dst_file for n in trace["nodes"]):
        return False, f"expected dst_file={dst_file!r} from {src_file}:{src_symbol}"
    return True, ""


def _build_cases() -> list[BenchmarkCase]:
    cases: list[BenchmarkCase] = []

    # ------------------------------------------------------------------
    # 1. PYTHON (2 vulnerable + 1 guarded)
    # ------------------------------------------------------------------
    py_abc_sink_src = (
        "import subprocess\n"
        "def run_shell(cmd: str):\n"
        "    return subprocess.Popen(cmd, shell=True)\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="py_vuln_abc_di_6hop",
            family="python",
            language="python",
            is_vulnerable=True,
            expected_min_hops=6,
            files={
                "api/routes.py": (
                    "from fastapi import FastAPI\n"
                    "from middleware.dispatch import dispatch_report\n"
                    "from adapters.pdf_renderer import PdfRenderer\n"
                    "from services.report_service import ReportService\n"
                    "app = FastAPI()\n"
                    "@app.get('/reports')\n"
                    "def report_endpoint(fmt: str):\n"
                    "    svc = ReportService(PdfRenderer())\n"
                    "    return dispatch_report(fmt, svc)\n"
                ),
                "middleware/dispatch.py": (
                    "from services.report_service import ReportService\n"
                    "def dispatch_report(fmt: str, svc: ReportService):\n"
                    "    return svc.generate(fmt)\n"
                ),
                "services/report_service.py": (
                    "from domain.renderer import Renderer\n"
                    "class ReportService:\n"
                    "    def __init__(self, renderer: Renderer):\n"
                    "        self.renderer: Renderer = renderer\n"
                    "    def generate(self, fmt: str):\n"
                    "        return self.renderer.render(fmt)\n"
                ),
                "domain/renderer.py": (
                    "from abc import ABC, abstractmethod\n"
                    "class Renderer(ABC):\n"
                    "    @abstractmethod\n"
                    "    def render(self, fmt: str):\n"
                    "        raise NotImplementedError\n"
                ),
                "adapters/pdf_renderer.py": (
                    "from domain.renderer import Renderer\n"
                    "from infra.shell_exec import run_shell\n"
                    "class PdfRenderer(Renderer):\n"
                    "    def render(self, fmt: str):\n"
                    "        cmd = f'wkhtmltopdf --format {fmt} in.html out.pdf'\n"
                    "        return run_shell(cmd)\n"
                ),
                "infra/shell_exec.py": py_abc_sink_src,
            },
            entrypoint={"file_path": "api/routes.py", "line": 7, "symbol": "report_endpoint"},
            sink={
                "file_path": "infra/shell_exec.py",
                "line": 3,
                "pattern_id": "py-subprocess-shell",
                "cwe_id": "CWE-78",
                "severity": "critical",
            },
            sink_source=py_abc_sink_src,
            sink_params=["cmd"],
            expected_edge_kinds=("di_binding", "polymorphic_impl"),
            expected_cwe="CWE-78",
        )
    )

    py_celery_sink_src = "def run_query(cursor, sql: str):\n    return cursor.execute(sql)\n"
    cases.append(
        BenchmarkCase(
            case_id="py_vuln_celery_5hop",
            family="python",
            language="python",
            is_vulnerable=True,
            expected_min_hops=5,
            files={
                "api/jobs.py": (
                    "from fastapi import FastAPI\n"
                    "from services.job_dispatch import enqueue_export\n"
                    "app = FastAPI()\n"
                    "@app.post('/jobs')\n"
                    "def trigger_export(user_id: str):\n"
                    "    return enqueue_export(user_id)\n"
                ),
                "services/job_dispatch.py": (
                    "from workers.tasks import export_task\n"
                    "def enqueue_export(user_id: str):\n"
                    "    return export_task.delay(user_id)\n"
                ),
                "workers/tasks.py": (
                    "from utils.query_builder import build_sql\n"
                    "def export_task(user_id: str):\n"
                    "    return build_sql(user_id)\n"
                ),
                "utils/query_builder.py": (
                    "from infra.db_runner import run_query\n"
                    "def build_sql(user_id: str):\n"
                    "    sql = f\"SELECT * FROM users WHERE id = '{user_id}'\"\n"
                    "    return run_query(None, sql)\n"
                ),
                "infra/db_runner.py": py_celery_sink_src,
            },
            entrypoint={"file_path": "api/jobs.py", "line": 5, "symbol": "trigger_export"},
            sink={
                "file_path": "infra/db_runner.py",
                "line": 2,
                "pattern_id": "py-sqli-execute",
                "cwe_id": "CWE-89",
                "severity": "high",
            },
            sink_source=py_celery_sink_src,
            sink_params=["cursor", "sql"],
            expected_edge_kinds=("async_task",),
        )
    )

    py_guarded_sink_src = (
        "import shlex\n"
        "import subprocess\n"
        "def run_safe(cursor, fmt: str, cmd: str):\n"
        "    if fmt not in ('pdf', 'csv'):\n"
        "        raise ValueError('invalid')\n"
        "    cursor.execute('SELECT * FROM reports WHERE fmt = %s', (fmt,))\n"
        "    args = shlex.split(cmd)\n"
        "    return subprocess.Popen(args, shell=False)\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="py_guarded_6hop",
            family="python",
            language="python",
            is_vulnerable=False,
            expected_min_hops=6,
            files={
                "api/routes.py": (
                    "from fastapi import FastAPI\n"
                    "from middleware.auth import auth_dispatch\n"
                    "from adapters.safe_renderer import SafeRenderer\n"
                    "from services.report_service import ReportService\n"
                    "app = FastAPI()\n"
                    "@app.get('/reports/safe')\n"
                    "def safe_report_endpoint(fmt: str, user_role: str = 'guest'):\n"
                    "    svc = ReportService(SafeRenderer())\n"
                    "    return auth_dispatch(user_role, fmt, svc)\n"
                ),
                "middleware/auth.py": (
                    "from services.report_service import ReportService\n"
                    "def auth_dispatch(user_role: str, fmt: str, svc: ReportService):\n"
                    "    if user_role != 'admin':\n"
                    "        raise PermissionError('Forbidden')\n"
                    "    return svc.generate(fmt)\n"
                ),
                "services/report_service.py": (
                    "from domain.renderer import Renderer\n"
                    "class ReportService:\n"
                    "    def __init__(self, renderer: Renderer):\n"
                    "        self.renderer: Renderer = renderer\n"
                    "    def generate(self, fmt: str):\n"
                    "        return self.renderer.render(fmt)\n"
                ),
                "domain/renderer.py": (
                    "from abc import ABC, abstractmethod\n"
                    "class Renderer(ABC):\n"
                    "    @abstractmethod\n"
                    "    def render(self, fmt: str):\n"
                    "        raise NotImplementedError\n"
                ),
                "adapters/safe_renderer.py": (
                    "from domain.renderer import Renderer\n"
                    "from infra.safe_runner import run_safe\n"
                    "class SafeRenderer(Renderer):\n"
                    "    def render(self, fmt: str):\n"
                    "        return run_safe(None, fmt, 'echo report')\n"
                ),
                "infra/safe_runner.py": py_guarded_sink_src,
            },
            entrypoint={"file_path": "api/routes.py", "line": 7, "symbol": "safe_report_endpoint"},
            sink={
                "file_path": "infra/safe_runner.py",
                "line": 8,
                "pattern_id": "py-subprocess-safe",
                "cwe_id": "CWE-78",
                "severity": "medium",
            },
            sink_source=py_guarded_sink_src,
            sink_params=["cursor", "fmt", "cmd"],
            expected_edge_kinds=("di_binding", "polymorphic_impl"),
            expected_guard_kinds=("auth_check", "sanitizer"),
            expected_sanitizers=("allowlist", "parameterized_sql", "shlex.split", "shell=False"),
        )
    )

    # ------------------------------------------------------------------
    # 2. TYPESCRIPT (2 vulnerable + 1 guarded)
    # ------------------------------------------------------------------
    ts_di_sink_src = (
        "import * as child_process from 'child_process';\n"
        "export function runCli(fmt: string): void {\n"
        "  child_process.exec('convert ' + fmt);\n"
        "}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="ts_vuln_di_6hop",
            family="typescript",
            language="typescript",
            is_vulnerable=True,
            expected_min_hops=6,
            files={
                "api/exportController.ts": (
                    "import express from 'express';\n"
                    "import { dispatchExport } from '../middleware/dispatch';\n"
                    "const router = express.Router();\n"
                    "export function exportHandler(req: any, res: any): void {\n"
                    "  dispatchExport(req.query.fmt);\n"
                    "}\n"
                    "router.get('/export', exportHandler);\n"
                ),
                "middleware/dispatch.ts": (
                    "import { ExportService } from '../services/ExportService';\n"
                    "import { CliExporter } from '../adapters/CliExporter';\n"
                    "export function dispatchExport(fmt: string): void {\n"
                    "  const svc = new ExportService(new CliExporter());\n"
                    "  svc.run(fmt);\n"
                    "}\n"
                ),
                "services/ExportService.ts": (
                    "import { Exporter } from '../domain/Exporter';\n"
                    "export class ExportService {\n"
                    "  private exporter: Exporter;\n"
                    "  constructor(exporter: Exporter) {\n"
                    "    this.exporter = exporter;\n"
                    "  }\n"
                    "  run(fmt: string): void {\n"
                    "    this.exporter.execute(fmt);\n"
                    "  }\n"
                    "}\n"
                ),
                "domain/Exporter.ts": (
                    "export interface Exporter {\n  execute(fmt: string): void;\n}\n"
                ),
                "adapters/CliExporter.ts": (
                    "import { Exporter } from '../domain/Exporter';\n"
                    "import { runCli } from '../infra/cliRunner';\n"
                    "export class CliExporter implements Exporter {\n"
                    "  execute(fmt: string): void {\n"
                    "    runCli(fmt);\n"
                    "  }\n"
                    "}\n"
                ),
                "infra/cliRunner.ts": ts_di_sink_src,
            },
            entrypoint={
                "file_path": "api/exportController.ts",
                "line": 4,
                "symbol": "exportHandler",
            },
            sink={
                "file_path": "infra/cliRunner.ts",
                "line": 3,
                "pattern_id": "ts-cmd-exec",
                "cwe_id": "CWE-78",
                "severity": "critical",
            },
            sink_source=ts_di_sink_src,
            sink_params=["fmt"],
            expected_edge_kinds=("di_binding", "polymorphic_impl"),
            expected_cwe="CWE-78",
        )
    )

    ts_then_sink_src = (
        "export function execUserQuery(db: any, sql: string): any {\n  return db.query(sql);\n}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="ts_vuln_express_then_5hop",
            family="typescript",
            language="typescript",
            is_vulnerable=True,
            expected_min_hops=5,
            files={
                "routes/users.ts": (
                    "import express from 'express';\n"
                    "import { forwardUserLookup } from '../middleware/adapter';\n"
                    "const router = express.Router();\n"
                    "function auditMiddleware(req: any, res: any, next: any): void {\n"
                    "  next();\n"
                    "}\n"
                    "export function listUsersHandler(req: any, res: any): void {\n"
                    "  forwardUserLookup(req.query.id);\n"
                    "}\n"
                    "router.use(auditMiddleware);\n"
                    "router.get('/users', auditMiddleware, listUsersHandler);\n"
                ),
                "middleware/adapter.ts": (
                    "import { loadUsers } from '../services/userLoader';\n"
                    "export function forwardUserLookup(id: string): any {\n"
                    "  return loadUsers(id);\n"
                    "}\n"
                ),
                "services/userLoader.ts": (
                    "import { formatUserQuery } from '../helpers/userFormatter';\n"
                    "export function loadUsers(id: string): any {\n"
                    "  return Promise.resolve(id).then(formatUserQuery);\n"
                    "}\n"
                ),
                "helpers/userFormatter.ts": (
                    "import { execUserQuery } from '../db/queryExec';\n"
                    "export function formatUserQuery(id: string): any {\n"
                    "  const sql = `SELECT * FROM users WHERE id = ${id}`;\n"
                    "  return execUserQuery(null, sql);\n"
                    "}\n"
                ),
                "db/queryExec.ts": ts_then_sink_src,
            },
            entrypoint={"file_path": "routes/users.ts", "line": 7, "symbol": "listUsersHandler"},
            sink={
                "file_path": "db/queryExec.ts",
                "line": 2,
                "pattern_id": "ts-sqli-query",
                "cwe_id": "CWE-89",
                "severity": "high",
            },
            sink_source=ts_then_sink_src,
            sink_params=["db", "sql"],
            expected_edge_kinds=("callback",),
            extra_check=lambda g, _ctx: _check_edge_present(
                g, "listUsersHandler", "routes/users.ts", "middleware", "routes/users.ts"
            ),
        )
    )

    ts_guarded_sink_src = (
        "export function runSafeQuery(db: any, userId: string, html: string): any {\n"
        "  const safeId = parseInt(userId, 10);\n"
        "  const safeHtml = escapeHtml(html);\n"
        "  void safeHtml;\n"
        "  return db.query('SELECT * FROM users WHERE id = ?', [safeId]);\n"
        "}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="ts_guarded_6hop",
            family="typescript",
            language="typescript",
            is_vulnerable=False,
            expected_min_hops=6,
            files={
                "api/safeController.ts": (
                    "import express from 'express';\n"
                    "import { authorizeAndDispatch } from '../middleware/auth';\n"
                    "const router = express.Router();\n"
                    "export function safeUserHandler(req: any, res: any): void {\n"
                    "  authorizeAndDispatch(req.query.id, req.user);\n"
                    "}\n"
                    "router.get('/safe-users', safeUserHandler);\n"
                ),
                "middleware/auth.ts": (
                    "import { SafeService } from '../services/SafeService';\n"
                    "import { ParamRepo } from '../adapters/ParamRepo';\n"
                    "export function authorizeAndDispatch(userId: string, user: any): void {\n"
                    "  if (!user) { throw new Error('Unauthorized'); }\n"
                    "  const svc = new SafeService(new ParamRepo());\n"
                    "  svc.fetch(userId);\n"
                    "}\n"
                ),
                "services/SafeService.ts": (
                    "import { UserReader } from '../domain/UserReader';\n"
                    "export class SafeService {\n"
                    "  private reader: UserReader;\n"
                    "  constructor(reader: UserReader) {\n"
                    "    this.reader = reader;\n"
                    "  }\n"
                    "  fetch(userId: string): void {\n"
                    "    this.reader.load(userId);\n"
                    "  }\n"
                    "}\n"
                ),
                "domain/UserReader.ts": (
                    "export interface UserReader {\n  load(userId: string): void;\n}\n"
                ),
                "adapters/ParamRepo.ts": (
                    "import { UserReader } from '../domain/UserReader';\n"
                    "import { runSafeQuery } from '../infra/safeQuery';\n"
                    "export class ParamRepo implements UserReader {\n"
                    "  load(userId: string): void {\n"
                    "    runSafeQuery(null, userId, '');\n"
                    "  }\n"
                    "}\n"
                ),
                "infra/safeQuery.ts": ts_guarded_sink_src,
            },
            entrypoint={
                "file_path": "api/safeController.ts",
                "line": 4,
                "symbol": "safeUserHandler",
            },
            sink={
                "file_path": "infra/safeQuery.ts",
                "line": 5,
                "pattern_id": "ts-sqli-safe",
                "cwe_id": "CWE-89",
                "severity": "medium",
            },
            sink_source=ts_guarded_sink_src,
            sink_params=["db", "userId", "html"],
            expected_edge_kinds=("di_binding", "polymorphic_impl"),
            expected_guard_kinds=("auth_check",),
            expected_sanitizers=("parseInt()", "html_escape", "parameterized_sql"),
        )
    )

    # ------------------------------------------------------------------
    # 3. JAVA (2 vulnerable + 1 guarded)
    # ------------------------------------------------------------------
    java_sqli_sink_src = (
        "public class QueryHelper {\n"
        "  public String runRaw(Statement stmt, String sql) throws Exception {\n"
        "    return stmt.executeQuery(sql).toString();\n"
        "  }\n"
        "}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="java_vuln_spring_di_6hop",
            family="java",
            language="java",
            is_vulnerable=True,
            expected_min_hops=6,
            files={
                "src/main/java/com/acme/web/UserController.java": (
                    "package com.acme.web;\n"
                    "import org.springframework.web.bind.annotation.GetMapping;\n"
                    "import org.springframework.beans.factory.annotation.Autowired;\n"
                    "import com.acme.service.UserService;\n"
                    "public class UserController {\n"
                    "  @Autowired\n"
                    "  private UserService userService;\n"
                    '  @GetMapping("/users")\n'
                    "  public String findUser(String id) throws Exception {\n"
                    "    return userService.lookup(id);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/filter/TraceFilter.java": (
                    "package com.acme.filter;\n"
                    "import org.springframework.web.filter.OncePerRequestFilter;\n"
                    "public class TraceFilter extends OncePerRequestFilter {\n"
                    "  protected void doFilterInternal(Object req, Object res, Object chain) {}\n"
                    "}\n"
                ),
                "src/main/java/com/acme/service/UserService.java": (
                    "package com.acme.service;\n"
                    "import org.springframework.beans.factory.annotation.Autowired;\n"
                    "import com.acme.domain.UserRepo;\n"
                    "public class UserService {\n"
                    "  @Autowired\n"
                    "  private UserRepo userRepo;\n"
                    "  public String lookup(String id) throws Exception {\n"
                    "    return userRepo.fetch(id);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/domain/UserRepo.java": (
                    "package com.acme.domain;\n"
                    "public interface UserRepo {\n"
                    "  String fetch(String id) throws Exception;\n"
                    "}\n"
                ),
                "src/main/java/com/acme/repo/JdbcUserRepo.java": (
                    "package com.acme.repo;\n"
                    "import com.acme.domain.UserRepo;\n"
                    "import com.acme.util.SqlComposer;\n"
                    "public class JdbcUserRepo implements UserRepo {\n"
                    "  private SqlComposer sqlComposer;\n"
                    "  public String fetch(String id) throws Exception {\n"
                    "    return sqlComposer.composeAndRun(id);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/util/SqlComposer.java": (
                    "package com.acme.util;\n"
                    "import com.acme.infra.QueryHelper;\n"
                    "public class SqlComposer {\n"
                    "  private QueryHelper queryHelper;\n"
                    "  public String composeAndRun(String id) throws Exception {\n"
                    '    String sql = "SELECT * FROM users WHERE id = " + id;\n'
                    "    return queryHelper.runRaw(null, sql);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/infra/QueryHelper.java": (
                    "package com.acme.infra;\n" + java_sqli_sink_src
                ),
            },
            entrypoint={
                "file_path": "src/main/java/com/acme/web/UserController.java",
                "line": 9,
                "symbol": "findUser",
            },
            sink={
                "file_path": "src/main/java/com/acme/infra/QueryHelper.java",
                "line": 4,
                "pattern_id": "java-sqli-execute",
                "cwe_id": "CWE-89",
                "severity": "critical",
            },
            sink_source=java_sqli_sink_src,
            sink_params=["stmt", "sql"],
            expected_edge_kinds=("di_binding", "polymorphic_impl"),
            extra_check=lambda g, _ctx: _check_edge_present(
                g,
                "findUser",
                "src/main/java/com/acme/web/UserController.java",
                "middleware",
                "src/main/java/com/acme/filter/TraceFilter.java",
            ),
        )
    )

    java_cmd_sink_src = (
        "public class ShellAdapter {\n"
        "  public void execShell(String cmd) throws Exception {\n"
        "    Runtime.getRuntime().exec(cmd);\n"
        "  }\n"
        "}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="java_vuln_spring_async_event_5hop",
            family="java",
            language="java",
            is_vulnerable=True,
            expected_min_hops=5,
            files={
                "src/main/java/com/acme/web/ReportController.java": (
                    "package com.acme.web;\n"
                    "import org.springframework.web.bind.annotation.PostMapping;\n"
                    "import com.acme.service.EventPublisher;\n"
                    "public class ReportController {\n"
                    "  private EventPublisher eventPublisher;\n"
                    '  @PostMapping("/run")\n'
                    "  public void triggerReport(String cmd) {\n"
                    "    eventPublisher.dispatch(cmd);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/service/EventPublisher.java": (
                    "package com.acme.service;\n"
                    "import com.acme.events.ReportEvent;\n"
                    "public class EventPublisher {\n"
                    "  public void dispatch(String cmd) {\n"
                    "    publisher.publishEvent(new ReportEvent(cmd));\n"
                    "  }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/events/ReportEvent.java": (
                    "package com.acme.events;\n"
                    "public class ReportEvent {\n"
                    "  private final String cmd;\n"
                    "  public ReportEvent(String cmd) { this.cmd = cmd; }\n"
                    "  public String getCmd() { return cmd; }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/listener/ReportListener.java": (
                    "package com.acme.listener;\n"
                    "import org.springframework.context.event.EventListener;\n"
                    "import com.acme.events.ReportEvent;\n"
                    "import com.acme.worker.AsyncWorker;\n"
                    "public class ReportListener {\n"
                    "  private AsyncWorker asyncWorker;\n"
                    "  @EventListener(ReportEvent.class)\n"
                    "  public void onReport(ReportEvent ev) throws Exception {\n"
                    "    asyncWorker.executeJob(ev.getCmd());\n"
                    "  }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/worker/AsyncWorker.java": (
                    "package com.acme.worker;\n"
                    "import org.springframework.scheduling.annotation.Async;\n"
                    "import com.acme.infra.ShellAdapter;\n"
                    "public class AsyncWorker {\n"
                    "  private ShellAdapter shellAdapter;\n"
                    "  @Async\n"
                    "  public void executeJob(String cmd) throws Exception {\n"
                    "    shellAdapter.execShell(cmd);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/infra/ShellAdapter.java": (
                    "package com.acme.infra;\n" + java_cmd_sink_src
                ),
            },
            entrypoint={
                "file_path": "src/main/java/com/acme/web/ReportController.java",
                "line": 7,
                "symbol": "triggerReport",
            },
            sink={
                "file_path": "src/main/java/com/acme/infra/ShellAdapter.java",
                "line": 4,
                "pattern_id": "java-runtime-exec",
                "cwe_id": "CWE-78",
                "severity": "critical",
            },
            sink_source=java_cmd_sink_src,
            sink_params=["cmd"],
            expected_edge_kinds=("event_topic", "async_task"),
            expected_cwe="CWE-78",
        )
    )

    java_guarded_sink_src = (
        "public class SafeQueryHelper {\n"
        "  public String runSafe(Connection conn, String id) throws Exception {\n"
        '    PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");\n'
        "    ps.setString(1, id);\n"
        "    return ps.executeQuery().toString();\n"
        "  }\n"
        "}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="java_guarded_6hop",
            family="java",
            language="java",
            is_vulnerable=False,
            expected_min_hops=6,
            files={
                "src/main/java/com/acme/web/SafeUserController.java": (
                    "package com.acme.web;\n"
                    "import org.springframework.web.bind.annotation.GetMapping;\n"
                    "import org.springframework.security.access.prepost.PreAuthorize;\n"
                    "import com.acme.service.SafeUserService;\n"
                    "public class SafeUserController {\n"
                    "  private SafeUserService userService;\n"
                    "  @PreAuthorize(\"hasRole('ADMIN')\")\n"
                    '  @GetMapping("/safe-users")\n'
                    "  public String findSafeUser(String id) throws Exception {\n"
                    "    return userService.lookup(id);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/service/SafeUserService.java": (
                    "package com.acme.service;\n"
                    "import com.acme.domain.SafeUserRepo;\n"
                    "public class SafeUserService {\n"
                    "  private SafeUserRepo userRepo;\n"
                    "  public String lookup(String id) throws Exception {\n"
                    "    return userRepo.fetch(id);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/domain/SafeUserRepo.java": (
                    "package com.acme.domain;\n"
                    "public interface SafeUserRepo {\n"
                    "  String fetch(String id) throws Exception;\n"
                    "}\n"
                ),
                "src/main/java/com/acme/repo/SafeJdbcRepo.java": (
                    "package com.acme.repo;\n"
                    "import com.acme.domain.SafeUserRepo;\n"
                    "import com.acme.util.SafeComposer;\n"
                    "public class SafeJdbcRepo implements SafeUserRepo {\n"
                    "  private SafeComposer composer;\n"
                    "  public String fetch(String id) throws Exception {\n"
                    "    return composer.dispatch(id);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/util/SafeComposer.java": (
                    "package com.acme.util;\n"
                    "import com.acme.infra.SafeQueryHelper;\n"
                    "public class SafeComposer {\n"
                    "  private SafeQueryHelper helper;\n"
                    "  public String dispatch(String id) throws Exception {\n"
                    "    return helper.runSafe(null, id);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/main/java/com/acme/infra/SafeQueryHelper.java": (
                    "package com.acme.infra;\n" + java_guarded_sink_src
                ),
            },
            entrypoint={
                "file_path": "src/main/java/com/acme/web/SafeUserController.java",
                "line": 9,
                "symbol": "findSafeUser",
            },
            sink={
                "file_path": "src/main/java/com/acme/infra/SafeQueryHelper.java",
                "line": 6,
                "pattern_id": "java-prepared-stmt",
                "cwe_id": "CWE-89",
                "severity": "medium",
            },
            sink_source=java_guarded_sink_src,
            sink_params=["conn", "id"],
            expected_edge_kinds=("di_binding", "polymorphic_impl"),
            expected_guard_kinds=("auth_check", "sanitizer"),
            expected_sanitizers=("parameterized_sql",),
        )
    )

    # ------------------------------------------------------------------
    # 4. GO (2 vulnerable + 1 guarded)
    # ------------------------------------------------------------------
    go_sqli_sink_src = (
        "package infra\n"
        "func QueryDb(db DbLike, sql string) string {\n"
        "    db.Query(sql)\n"
        "    return sql\n"
        "}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="go_vuln_gin_iface_6hop",
            family="go",
            language="go",
            is_vulnerable=True,
            expected_min_hops=6,
            files={
                "api/routes.go": (
                    "package api\n"
                    'import "github.com/gin-gonic/gin"\n'
                    'import "example.com/app/service"\n'
                    'import "example.com/app/repo"\n'
                    "func AuthMiddleware(c *gin.Context) { c.Next() }\n"
                    "func RegisterRoutes(r *gin.Engine) {\n"
                    '    v1 := r.Group("/v1")\n'
                    "    v1.Use(AuthMiddleware)\n"
                    '    v1.GET("/items", GetItemHandler)\n'
                    "}\n"
                    "func GetItemHandler(c *gin.Context) {\n"
                    '    id := c.Query("id")\n'
                    "    service.GetItem(&repo.SqlStore{}, id)\n"
                    "}\n"
                ),
                "domain/store.go": (
                    "package domain\ntype Store interface {\n    Find(id string) string\n}\n"
                ),
                "service/item_service.go": (
                    "package service\n"
                    'import "example.com/app/domain"\n'
                    "func GetItem(store domain.Store, id string) string {\n"
                    "    return store.Find(id)\n"
                    "}\n"
                ),
                "repo/sql_store.go": (
                    "package repo\n"
                    'import "example.com/app/helper"\n'
                    "type SqlStore struct{}\n"
                    "func (s *SqlStore) Find(id string) string {\n"
                    "    return helper.BuildAndRun(id)\n"
                    "}\n"
                ),
                "helper/sql_helper.go": (
                    "package helper\n"
                    'import "fmt"\n'
                    'import "example.com/app/infra"\n'
                    "func BuildAndRun(id string) string {\n"
                    '    sql := fmt.Sprintf("SELECT * FROM items WHERE id = %s", id)\n'
                    "    return infra.QueryDb(nil, sql)\n"
                    "}\n"
                ),
                "infra/db.go": go_sqli_sink_src,
            },
            entrypoint={"file_path": "api/routes.go", "line": 11, "symbol": "GetItemHandler"},
            sink={
                "file_path": "infra/db.go",
                "line": 3,
                "pattern_id": "go-sqli-query",
                "cwe_id": "CWE-89",
                "severity": "high",
            },
            sink_source=go_sqli_sink_src,
            sink_params=["db", "sql"],
            expected_edge_kinds=("di_binding", "polymorphic_impl"),
            extra_check=lambda g, _ctx: _check_edge_present(
                g, "GetItemHandler", "api/routes.go", "middleware", "api/routes.go"
            ),
        )
    )

    go_goroutine_sink_src = (
        "package infra\n"
        'import "os/exec"\n'
        "func ExecShell(cmd string) error {\n"
        '    return exec.Command("sh", "-c", cmd).Run()\n'
        "}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="go_vuln_goroutine_5hop",
            family="go",
            language="go",
            is_vulnerable=True,
            expected_min_hops=5,
            files={
                "api/task_handler.go": (
                    "package api\n"
                    'import "example.com/app/service"\n'
                    "func RunTaskHandler(cmd string) {\n"
                    "    service.DispatchTask(cmd)\n"
                    "}\n"
                ),
                "service/task_dispatch.go": (
                    "package service\n"
                    'import "example.com/app/worker"\n'
                    "func DispatchTask(cmd string) {\n"
                    "    go worker.RunWorker(cmd)\n"
                    "}\n"
                ),
                "worker/task_worker.go": (
                    "package worker\n"
                    'import "example.com/app/util"\n'
                    "func RunWorker(cmd string) {\n"
                    "    util.BuildAndExec(cmd)\n"
                    "}\n"
                ),
                "util/cmd_builder.go": (
                    "package util\n"
                    'import "example.com/app/infra"\n'
                    "func BuildAndExec(cmd string) {\n"
                    '    full := "convert " + cmd\n'
                    "    infra.ExecShell(full)\n"
                    "}\n"
                ),
                "infra/shell.go": go_goroutine_sink_src,
            },
            entrypoint={"file_path": "api/task_handler.go", "line": 3, "symbol": "RunTaskHandler"},
            sink={
                "file_path": "infra/shell.go",
                "line": 4,
                "pattern_id": "go-exec-shell",
                "cwe_id": "CWE-78",
                "severity": "critical",
            },
            sink_source=go_goroutine_sink_src,
            sink_params=["cmd"],
            expected_edge_kinds=("async_task",),
            expected_cwe="CWE-78",
        )
    )

    go_guarded_sink_src = (
        "package infra\n"
        'import "strconv"\n'
        "func SafeQueryDb(db DbLike, id string) string {\n"
        "    safeID, _ := strconv.Atoi(id)\n"
        '    db.Query("SELECT * FROM items WHERE id = $1", safeID)\n'
        "    return id\n"
        "}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="go_guarded_6hop",
            family="go",
            language="go",
            is_vulnerable=False,
            expected_min_hops=6,
            files={
                "api/routes.go": (
                    "package api\n"
                    'import "example.com/app/service"\n'
                    'import "example.com/app/repo"\n'
                    "func SafeItemHandler(id string) string {\n"
                    '    if !verify_token(id) { return "Unauthorized" }\n'
                    "    return service.GetSafeItem(&repo.SafeStore{}, id)\n"
                    "}\n"
                ),
                "domain/store.go": (
                    "package domain\n"
                    "type SafeStoreIface interface {\n"
                    "    FindSafe(id string) string\n"
                    "}\n"
                ),
                "service/safe_service.go": (
                    "package service\n"
                    'import "example.com/app/domain"\n'
                    "func GetSafeItem(store domain.SafeStoreIface, id string) string {\n"
                    "    return store.FindSafe(id)\n"
                    "}\n"
                ),
                "repo/safe_store.go": (
                    "package repo\n"
                    'import "example.com/app/helper"\n'
                    "type SafeStore struct{}\n"
                    "func (s *SafeStore) FindSafe(id string) string {\n"
                    "    return helper.ForwardSafe(id)\n"
                    "}\n"
                ),
                "helper/safe_helper.go": (
                    "package helper\n"
                    'import "example.com/app/infra"\n'
                    "func ForwardSafe(id string) string {\n"
                    "    return infra.SafeQueryDb(nil, id)\n"
                    "}\n"
                ),
                "infra/safe_db.go": go_guarded_sink_src,
            },
            entrypoint={"file_path": "api/routes.go", "line": 4, "symbol": "SafeItemHandler"},
            sink={
                "file_path": "infra/safe_db.go",
                "line": 5,
                "pattern_id": "go-sqli-safe",
                "cwe_id": "CWE-89",
                "severity": "medium",
            },
            sink_source=go_guarded_sink_src,
            sink_params=["db", "id"],
            expected_edge_kinds=("di_binding", "polymorphic_impl"),
            expected_guard_kinds=("auth_check",),
            expected_sanitizers=("strconv.Atoi()", "parameterized_sql"),
        )
    )

    # ------------------------------------------------------------------
    # 5. PHP (2 vulnerable + 1 guarded)
    # ------------------------------------------------------------------
    php_shell_sink_src = (
        "<?php\nfunction run_cmd_helper($arg) {\n    return shell_exec('ls ' . $arg);\n}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="php_vuln_shell_5hop",
            family="php",
            language="php",
            is_vulnerable=True,
            expected_min_hops=5,
            files={
                "controllers/ExportController.php": (
                    "<?php\n"
                    "namespace App\\Controllers;\n"
                    "use App\\Services\\ExportService;\n"
                    "class ExportController {\n"
                    "    private ExportService $service;\n"
                    "    public function __construct(ExportService $service) {\n"
                    "        $this->service = $service;\n"
                    "    }\n"
                    "    public function exportAction($arg) {\n"
                    "        return $this->service->process($arg);\n"
                    "    }\n"
                    "}\n"
                ),
                "services/ExportService.php": (
                    "<?php\n"
                    "namespace App\\Services;\n"
                    "use App\\Contracts\\RunnerInterface;\n"
                    "class ExportService {\n"
                    "    private RunnerInterface $runner;\n"
                    "    public function __construct(RunnerInterface $runner) {\n"
                    "        $this->runner = $runner;\n"
                    "    }\n"
                    "    public function process($arg) {\n"
                    "        return $this->runner->execute($arg);\n"
                    "    }\n"
                    "}\n"
                ),
                "contracts/RunnerInterface.php": (
                    "<?php\n"
                    "namespace App\\Contracts;\n"
                    "interface RunnerInterface {\n"
                    "    public function execute($arg);\n"
                    "}\n"
                ),
                "adapters/ShellRunner.php": (
                    "<?php\n"
                    "namespace App\\Adapters;\n"
                    "use App\\Contracts\\RunnerInterface;\n"
                    "require_once __DIR__ . '/../helpers/cmd_helper.php';\n"
                    "class ShellRunner implements RunnerInterface {\n"
                    "    public function execute($arg) {\n"
                    "        return run_cmd_helper($arg);\n"
                    "    }\n"
                    "}\n"
                ),
                "helpers/cmd_helper.php": php_shell_sink_src,
            },
            entrypoint={
                "file_path": "controllers/ExportController.php",
                "line": 9,
                "symbol": "exportAction",
            },
            sink={
                "file_path": "helpers/cmd_helper.php",
                "line": 3,
                "pattern_id": "php-shell-exec",
                "cwe_id": "CWE-78",
                "severity": "critical",
            },
            sink_source=php_shell_sink_src,
            sink_params=["$arg"],
            expected_edge_kinds=("polymorphic_impl",),
            expected_cwe="CWE-78",
        )
    )

    php_sqli_sink_src = (
        "<?php\n"
        "function query_user_helper($conn, $id) {\n"
        "    return mysqli_query($conn, 'SELECT * FROM users WHERE id = ' . $id);\n"
        "}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="php_vuln_sqli_5hop",
            family="php",
            language="php",
            is_vulnerable=True,
            expected_min_hops=5,
            files={
                "controllers/UserController.php": (
                    "<?php\n"
                    "namespace App\\Controllers;\n"
                    "use App\\Services\\UserService;\n"
                    "class UserController {\n"
                    "    private UserService $service;\n"
                    "    public function __construct(UserService $service) {\n"
                    "        $this->service = $service;\n"
                    "    }\n"
                    "    public function showAction($id) {\n"
                    "        return $this->service->fetch($id);\n"
                    "    }\n"
                    "}\n"
                ),
                "services/UserService.php": (
                    "<?php\n"
                    "namespace App\\Services;\n"
                    "use App\\Contracts\\UserRepoInterface;\n"
                    "class UserService {\n"
                    "    private UserRepoInterface $repo;\n"
                    "    public function __construct(UserRepoInterface $repo) {\n"
                    "        $this->repo = $repo;\n"
                    "    }\n"
                    "    public function fetch($id) {\n"
                    "        return $this->repo->findById($id);\n"
                    "    }\n"
                    "}\n"
                ),
                "contracts/UserRepoInterface.php": (
                    "<?php\n"
                    "namespace App\\Contracts;\n"
                    "interface UserRepoInterface {\n"
                    "    public function findById($id);\n"
                    "}\n"
                ),
                "adapters/MysqlUserRepo.php": (
                    "<?php\n"
                    "namespace App\\Adapters;\n"
                    "use App\\Contracts\\UserRepoInterface;\n"
                    "require_once __DIR__ . '/../helpers/db_helper.php';\n"
                    "class MysqlUserRepo implements UserRepoInterface {\n"
                    "    public function findById($id) {\n"
                    "        return query_user_helper(null, $id);\n"
                    "    }\n"
                    "}\n"
                ),
                "helpers/db_helper.php": php_sqli_sink_src,
            },
            entrypoint={
                "file_path": "controllers/UserController.php",
                "line": 9,
                "symbol": "showAction",
            },
            sink={
                "file_path": "helpers/db_helper.php",
                "line": 3,
                "pattern_id": "php-mysqli-sqli",
                "cwe_id": "CWE-89",
                "severity": "high",
            },
            sink_source=php_sqli_sink_src,
            sink_params=["$conn", "$id"],
            expected_edge_kinds=("polymorphic_impl",),
            expected_cwe="CWE-89",
        )
    )

    php_guarded_sink_src = (
        "<?php\n"
        "function safe_helper($pdo, $id, $arg) {\n"
        "    $stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?');\n"
        "    $stmt->execute([$id]);\n"
        "    $safeArg = escapeshellarg($arg);\n"
        "    return shell_exec('ls ' . $safeArg);\n"
        "}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="php_guarded_5hop",
            family="php",
            language="php",
            is_vulnerable=False,
            expected_min_hops=5,
            files={
                "controllers/SafeController.php": (
                    "<?php\n"
                    "require_once __DIR__ . '/../services/SafeService.php';\n"
                    "function safeHandler($id, $arg) {\n"
                    "    if (!check_permission($id)) { throw new Exception('Forbidden'); }\n"
                    "    return safe_service_dispatch($id, $arg);\n"
                    "}\n"
                ),
                "services/SafeService.php": (
                    "<?php\n"
                    "require_once __DIR__ . '/../adapters/SafeAdapter.php';\n"
                    "function safe_service_dispatch($id, $arg) {\n"
                    "    return safe_adapter_run($id, $arg);\n"
                    "}\n"
                ),
                "adapters/SafeAdapter.php": (
                    "<?php\n"
                    "require_once __DIR__ . '/../utils/SafeUtil.php';\n"
                    "function safe_adapter_run($id, $arg) {\n"
                    "    return safe_util_forward($id, $arg);\n"
                    "}\n"
                ),
                "utils/SafeUtil.php": (
                    "<?php\n"
                    "require_once __DIR__ . '/../helpers/safe_helper.php';\n"
                    "function safe_util_forward($id, $arg) {\n"
                    "    return safe_helper(null, $id, $arg);\n"
                    "}\n"
                ),
                "helpers/safe_helper.php": php_guarded_sink_src,
            },
            entrypoint={
                "file_path": "controllers/SafeController.php",
                "line": 3,
                "symbol": "safeHandler",
            },
            sink={
                "file_path": "helpers/safe_helper.php",
                "line": 6,
                "pattern_id": "php-safe-exec",
                "cwe_id": "CWE-78",
                "severity": "medium",
            },
            sink_source=php_guarded_sink_src,
            sink_params=["$pdo", "$id", "$arg"],
            expected_guard_kinds=("auth_check",),
            expected_sanitizers=("parameterized_sql", "shell_escape"),
        )
    )

    # ------------------------------------------------------------------
    # 6. C/C++ (2 vulnerable + 1 guarded)
    # ------------------------------------------------------------------
    cpp_strcpy_sink_src = (
        "#include <cstring>\n"
        "void copyIntoBuffer(const char* src) {\n"
        "    char buf[64];\n"
        "    strcpy(buf, src);\n"
        "}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="cpp_vuln_strcpy_5hop",
            family="cpp",
            language="cpp",
            is_vulnerable=True,
            expected_min_hops=5,
            files={
                "include/payload.hpp": "void routePayload(const char* input);\n",
                "include/copy_ops.hpp": "void unsafeCopy(const char* src);\n",
                "include/buf_util.hpp": "void copyIntoBuffer(const char* src);\n",
                "api/request_handler.cpp": (
                    '#include "../include/payload.hpp"\n'
                    "void handleRequest(const char* input) {\n"
                    "    routePayload(input);\n"
                    "}\n"
                ),
                "router/payload_router.cpp": (
                    '#include "../include/payload.hpp"\n'
                    '#include "../include/copy_ops.hpp"\n'
                    "void formatPayload(const char* input) {\n"
                    "    unsafeCopy(input);\n"
                    "}\n"
                    "void routePayload(const char* input) {\n"
                    "    formatPayload(input);\n"
                    "}\n"
                ),
                "src/copy_ops.cpp": (
                    '#include "../include/copy_ops.hpp"\n'
                    '#include "../include/buf_util.hpp"\n'
                    "void unsafeCopy(const char* src) {\n"
                    "    copyIntoBuffer(src);\n"
                    "}\n"
                ),
                "src/buf_util.cpp": ('#include "../include/buf_util.hpp"\n' + cpp_strcpy_sink_src),
            },
            entrypoint={
                "file_path": "api/request_handler.cpp",
                "line": 2,
                "symbol": "handleRequest",
            },
            sink={
                "file_path": "src/buf_util.cpp",
                "line": 5,
                "pattern_id": "cpp-strcpy",
                "cwe_id": "CWE-120",
                "severity": "critical",
            },
            sink_source=cpp_strcpy_sink_src,
            sink_params=["src"],
            expected_unsafe=("strcpy",),
            expected_cwe="CWE-120",
            extra_check=lambda g, _ctx: _check_edge_present(
                g, "unsafeCopy", "include/copy_ops.hpp", "polymorphic_impl", "src/copy_ops.cpp"
            ),
        )
    )

    cpp_fmt_sink_src = (
        "#include <cstdio>\nvoid logUserMsg(const char* msg) {\n    printf(msg);\n}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="cpp_vuln_format_5hop",
            family="cpp",
            language="cpp",
            is_vulnerable=True,
            expected_min_hops=5,
            files={
                "include/audit.hpp": "void dispatchAudit(const char* msg);\n",
                "include/log_ops.hpp": "void logUserMsg(const char* msg);\n",
                "api/audit_handler.cpp": (
                    '#include "../include/audit.hpp"\n'
                    "void auditHandler(const char* msg) {\n"
                    "    dispatchAudit(msg);\n"
                    "}\n"
                ),
                "service/audit_service.cpp": (
                    '#include "../include/audit.hpp"\n'
                    "void forwardAudit(const char* msg);\n"
                    "void dispatchAudit(const char* msg) {\n"
                    "    forwardAudit(msg);\n"
                    "}\n"
                ),
                "util/audit_format.cpp": (
                    '#include "../include/log_ops.hpp"\n'
                    "void emitAudit(const char* msg) {\n"
                    "    logUserMsg(msg);\n"
                    "}\n"
                    "void forwardAudit(const char* msg) {\n"
                    "    emitAudit(msg);\n"
                    "}\n"
                ),
                "src/log_ops.cpp": ('#include "../include/log_ops.hpp"\n' + cpp_fmt_sink_src),
            },
            entrypoint={"file_path": "api/audit_handler.cpp", "line": 2, "symbol": "auditHandler"},
            sink={
                "file_path": "src/log_ops.cpp",
                "line": 4,
                "pattern_id": "cpp-printf-var",
                "cwe_id": "CWE-134",
                "severity": "high",
            },
            sink_source=cpp_fmt_sink_src,
            sink_params=["msg"],
            expected_unsafe=("printf(var)",),
            expected_cwe="CWE-134",
            extra_check=lambda g, _ctx: _check_edge_present(
                g, "logUserMsg", "include/log_ops.hpp", "polymorphic_impl", "src/log_ops.cpp"
            ),
        )
    )

    cpp_guarded_sink_src = (
        "#include <cstdio>\n"
        "#include <cstring>\n"
        "void safeCopyAndLog(const char* src, int len) {\n"
        "    char buf[64];\n"
        "    if (len >= sizeof(buf)) { return; }\n"
        "    strncpy(buf, src, sizeof(buf) - 1);\n"
        '    printf("%s", buf);\n'
        "}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="cpp_guarded_5hop",
            family="cpp",
            language="cpp",
            is_vulnerable=False,
            expected_min_hops=5,
            files={
                "include/safe_ops.hpp": "void safeDispatch(const char* src, int len);\n",
                "include/safe_sink.hpp": "void safeCopyAndLog(const char* src, int len);\n",
                "api/safe_handler.cpp": (
                    '#include "../include/safe_ops.hpp"\n'
                    "void safeHandler(const char* src, int len) {\n"
                    "    safeDispatch(src, len);\n"
                    "}\n"
                ),
                "service/safe_service.cpp": (
                    '#include "../include/safe_ops.hpp"\n'
                    '#include "../include/safe_sink.hpp"\n'
                    "void safeForward(const char* src, int len) {\n"
                    "    safeCopyAndLog(src, len);\n"
                    "}\n"
                    "void safeValidate(const char* src, int len) {\n"
                    "    safeForward(src, len);\n"
                    "}\n"
                    "void safeDispatch(const char* src, int len) {\n"
                    "    safeValidate(src, len);\n"
                    "}\n"
                ),
                "src/safe_sink.cpp": (
                    '#include "../include/safe_sink.hpp"\n' + cpp_guarded_sink_src
                ),
            },
            entrypoint={"file_path": "api/safe_handler.cpp", "line": 2, "symbol": "safeHandler"},
            sink={
                "file_path": "src/safe_sink.cpp",
                "line": 7,
                "pattern_id": "cpp-safe-copy",
                "cwe_id": "CWE-120",
                "severity": "low",
            },
            sink_source=cpp_guarded_sink_src,
            sink_params=["src", "len"],
            expected_sanitizers=("bounds_check", "strncpy"),
        )
    )

    # ------------------------------------------------------------------
    # 7. RUST (3 vulnerable + 1 guarded)
    # ------------------------------------------------------------------
    rs_transmute_sink_src = (
        "pub fn cast_helper(input: u64) -> usize {\n"
        "    unsafe {\n"
        "        std::mem::transmute(input)\n"
        "    }\n"
        "}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="rs_vuln_transmute_5hop",
            family="rust",
            language="rust",
            is_vulnerable=True,
            expected_min_hops=5,
            files={
                "src/handlers/cast.rs": (
                    "use axum::{routing::get, Router};\n"
                    "use crate::service::cast_service::dispatch_cast;\n"
                    "use crate::impls::raw_codec::RawCodec;\n"
                    "pub fn router() -> Router {\n"
                    '    Router::new().route("/cast", get(cast_handler))\n'
                    "}\n"
                    "pub async fn cast_handler(input: u64) -> usize {\n"
                    "    dispatch_cast(&RawCodec, input)\n"
                    "}\n"
                ),
                "src/service/cast_service.rs": (
                    "use crate::traits::codec::Codec;\n"
                    "pub fn dispatch_cast(codec: &dyn Codec, input: u64) -> usize {\n"
                    "    codec.decode(input)\n"
                    "}\n"
                ),
                "src/traits/codec.rs": (
                    "pub trait Codec {\n    fn decode(&self, input: u64) -> usize;\n}\n"
                ),
                "src/impls/raw_codec.rs": (
                    "use crate::traits::codec::Codec;\n"
                    "use crate::unsafe_ops::cast_helper::cast_helper;\n"
                    "pub struct RawCodec;\n"
                    "impl Codec for RawCodec {\n"
                    "    fn decode(&self, input: u64) -> usize {\n"
                    "        cast_helper(input)\n"
                    "    }\n"
                    "}\n"
                ),
                "src/unsafe_ops/cast_helper.rs": rs_transmute_sink_src,
            },
            entrypoint={"file_path": "src/handlers/cast.rs", "line": 6, "symbol": "cast_handler"},
            sink={
                "file_path": "src/unsafe_ops/cast_helper.rs",
                "line": 3,
                "pattern_id": "rs-unsafe-transmute",
                "cwe_id": "CWE-119",
                "severity": "high",
            },
            sink_source=rs_transmute_sink_src,
            sink_params=["input"],
            expected_unsafe=("unsafe_block", "transmute"),
            expected_cwe="CWE-119",
            extra_check=lambda g, _ctx: _check_edge_present(
                g, "decode", "src/traits/codec.rs", "polymorphic_impl", "src/impls/raw_codec.rs"
            ),
        )
    )

    rs_raw_parts_sink_src = (
        "pub fn slice_helper(ptr: *const u8, len: usize) -> &'static [u8] {\n"
        "    unsafe {\n"
        "        std::slice::from_raw_parts(ptr, len)\n"
        "    }\n"
        "}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="rs_vuln_from_raw_parts_5hop",
            family="rust",
            language="rust",
            is_vulnerable=True,
            expected_min_hops=5,
            files={
                "src/handlers/slice.rs": (
                    "use axum::{routing::get, Router};\n"
                    "use crate::service::slice_service::dispatch_slice;\n"
                    "use crate::impls::raw_reader::RawReader;\n"
                    "pub fn router() -> Router {\n"
                    '    Router::new().route("/slice", get(slice_handler))\n'
                    "}\n"
                    "pub async fn slice_handler(ptr: *const u8, len: usize) -> usize {\n"
                    "    dispatch_slice(&RawReader, ptr, len)\n"
                    "}\n"
                ),
                "src/service/slice_service.rs": (
                    "use crate::traits::reader::SliceReader;\n"
                    "pub fn dispatch_slice(reader: &dyn SliceReader, ptr: *const u8, len: usize) -> usize {\n"
                    "    reader.read_buf(ptr, len)\n"
                    "}\n"
                ),
                "src/traits/reader.rs": (
                    "pub trait SliceReader {\n"
                    "    fn read_buf(&self, ptr: *const u8, len: usize) -> usize;\n"
                    "}\n"
                ),
                "src/impls/raw_reader.rs": (
                    "use crate::traits::reader::SliceReader;\n"
                    "use crate::unsafe_ops::slice_helper::slice_helper;\n"
                    "pub struct RawReader;\n"
                    "impl SliceReader for RawReader {\n"
                    "    fn read_buf(&self, ptr: *const u8, len: usize) -> usize {\n"
                    "        slice_helper(ptr, len).len()\n"
                    "    }\n"
                    "}\n"
                ),
                "src/unsafe_ops/slice_helper.rs": rs_raw_parts_sink_src,
            },
            entrypoint={"file_path": "src/handlers/slice.rs", "line": 6, "symbol": "slice_handler"},
            sink={
                "file_path": "src/unsafe_ops/slice_helper.rs",
                "line": 3,
                "pattern_id": "rs-unsafe-from-raw-parts",
                "cwe_id": "CWE-119",
                "severity": "high",
            },
            sink_source=rs_raw_parts_sink_src,
            sink_params=["ptr", "len"],
            expected_unsafe=("unsafe_block", "from_raw_parts"),
            expected_cwe="CWE-119",
            extra_check=lambda g, _ctx: _check_edge_present(
                g, "read_buf", "src/traits/reader.rs", "polymorphic_impl", "src/impls/raw_reader.rs"
            ),
        )
    )

    rs_cmd_sink_src = (
        "use std::process::Command;\n"
        "pub fn exec_shell(cmd: &str) {\n"
        '    let _ = Command::new("sh").arg("-c").arg(cmd).status();\n'
        "}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="rs_vuln_command_5hop",
            family="rust",
            language="rust",
            is_vulnerable=True,
            expected_min_hops=5,
            files={
                "src/handlers/run.rs": (
                    "use axum::{routing::post, Router};\n"
                    "use crate::service::run_service::dispatch_run;\n"
                    "use crate::impls::sh_runner::ShRunner;\n"
                    "pub fn router() -> Router {\n"
                    '    Router::new().route("/run", post(run_handler))\n'
                    "}\n"
                    "pub async fn run_handler(cmd: String) {\n"
                    "    dispatch_run(&ShRunner, &cmd);\n"
                    "}\n"
                ),
                "src/service/run_service.rs": (
                    "use crate::traits::runner::ShellRunner;\n"
                    "pub fn dispatch_run(runner: &dyn ShellRunner, cmd: &str) {\n"
                    "    runner.run_task(cmd);\n"
                    "}\n"
                ),
                "src/traits/runner.rs": (
                    "pub trait ShellRunner {\n    fn run_task(&self, cmd: &str);\n}\n"
                ),
                "src/impls/sh_runner.rs": (
                    "use crate::traits::runner::ShellRunner;\n"
                    "use crate::infra::shell::exec_shell;\n"
                    "pub struct ShRunner;\n"
                    "impl ShellRunner for ShRunner {\n"
                    "    fn run_task(&self, cmd: &str) {\n"
                    "        exec_shell(cmd);\n"
                    "    }\n"
                    "}\n"
                ),
                "src/infra/shell.rs": rs_cmd_sink_src,
            },
            entrypoint={"file_path": "src/handlers/run.rs", "line": 6, "symbol": "run_handler"},
            sink={
                "file_path": "src/infra/shell.rs",
                "line": 3,
                "pattern_id": "rs-cmd-shell",
                "cwe_id": "CWE-78",
                "severity": "critical",
            },
            sink_source=rs_cmd_sink_src,
            sink_params=["cmd"],
            expected_unsafe=('Command::new("sh")',),
            expected_cwe="CWE-78",
            extra_check=lambda g, _ctx: _check_edge_present(
                g, "run_task", "src/traits/runner.rs", "polymorphic_impl", "src/impls/sh_runner.rs"
            ),
        )
    )

    rs_guarded_sink_src = (
        "use std::process::Command;\n"
        "pub fn safe_exec_and_query(val: &str) {\n"
        '    let _ = Command::new("echo").arg(val).status();\n'
        '    let _ = sqlx::query("SELECT * FROM users WHERE id = $1").bind(val);\n'
        "}\n"
    )
    cases.append(
        BenchmarkCase(
            case_id="rs_guarded_5hop",
            family="rust",
            language="rust",
            is_vulnerable=False,
            expected_min_hops=5,
            files={
                "src/handlers/safe.rs": (
                    "use axum::{routing::get, Router};\n"
                    "use crate::service::safe_service::dispatch_safe;\n"
                    "use crate::impls::guarded_runner::GuardedRunner;\n"
                    "pub fn router() -> Router {\n"
                    '    Router::new().route("/safe", get(safe_handler))\n'
                    "}\n"
                    "pub async fn safe_handler(val: String) {\n"
                    "    if !require_auth(&val) { return; }\n"
                    "    dispatch_safe(&GuardedRunner, &val);\n"
                    "}\n"
                ),
                "src/service/safe_service.rs": (
                    "use crate::traits::safe_runner::SafeRunner;\n"
                    "pub fn dispatch_safe(runner: &dyn SafeRunner, val: &str) {\n"
                    "    runner.run_safe(val);\n"
                    "}\n"
                ),
                "src/traits/safe_runner.rs": (
                    "pub trait SafeRunner {\n    fn run_safe(&self, val: &str);\n}\n"
                ),
                "src/impls/guarded_runner.rs": (
                    "use crate::traits::safe_runner::SafeRunner;\n"
                    "use crate::infra::safe_ops::safe_exec_and_query;\n"
                    "pub struct GuardedRunner;\n"
                    "impl SafeRunner for GuardedRunner {\n"
                    "    fn run_safe(&self, val: &str) {\n"
                    "        safe_exec_and_query(val);\n"
                    "    }\n"
                    "}\n"
                ),
                "src/infra/safe_ops.rs": rs_guarded_sink_src,
            },
            entrypoint={"file_path": "src/handlers/safe.rs", "line": 6, "symbol": "safe_handler"},
            sink={
                "file_path": "src/infra/safe_ops.rs",
                "line": 4,
                "pattern_id": "rs-safe-ops",
                "cwe_id": "CWE-89",
                "severity": "low",
            },
            sink_source=rs_guarded_sink_src,
            sink_params=["val"],
            expected_guard_kinds=("auth_check",),
            expected_sanitizers=("constant_argv", "parameterized_sql"),
        )
    )

    return cases


def test_v9_multilang_22_case_callchain_and_taint_benchmark(tmp_path: Path) -> None:
    cases = _build_cases()
    assert len(cases) == 22
    vuln_cases = [c for c in cases if c.is_vulnerable]
    guarded_cases = [c for c in cases if not c.is_vulnerable]
    assert len(vuln_cases) == 15
    assert len(guarded_cases) == 7
    assert {c.family for c in cases} == {"python", "typescript", "java", "go", "php", "cpp", "rust"}

    store = OfflineVulnDbStore(data_dir=tmp_path / "vuln_store")

    t_start = time.perf_counter()
    vuln_hits: list[str] = []
    vuln_chain_hits: list[str] = []
    vuln_misses: list[tuple[str, str]] = []
    guard_hits: list[str] = []
    guard_misses: list[tuple[str, str]] = []
    offline_db_notes: list[str] = []

    for case in cases:
        repo = tmp_path / case.case_id
        _write_files(repo, case.files)

        with CodeIndex(repo) as index:
            index.build()
            graph = CallSupergraph.from_code_index(index)
            chains = graph.trace_multi_hop_chains(
                [case.entrypoint],
                [case.sink],
                max_hops=10,
            )
            summaries = graph.compute_compositional_summaries(chains) if chains else {}

        taint = analyze_function_taint(case.language, case.sink_source, case.sink_params)
        db_hits = scan_code_with_offline_db(repo, store=store)

        if case.expected_cwe:
            if not any(h.get("cwe_id") == case.expected_cwe for h in db_hits):
                offline_db_notes.append(
                    f"{case.case_id}: expected offline DB CWE {case.expected_cwe}, got {[h.get('cwe_id') for h in db_hits]}"
                )

        if case.is_vulnerable:
            chain_ok = bool(chains) and chains[0].hop_count >= case.expected_min_hops
            if chain_ok and taint.tainted_params_to_sink:
                vuln_chain_hits.append(case.case_id)
            reasons: list[str] = []
            if not chains:
                reasons.append("no multi-hop chain traced")
            else:
                chain = chains[0]
                if chain.hop_count < case.expected_min_hops:
                    reasons.append(f"hop_count={chain.hop_count} < {case.expected_min_hops}")
                for ek in case.expected_edge_kinds:
                    if ek not in chain.edge_kinds:
                        reasons.append(f"missing edge_kind={ek!r} (got {chain.edge_kinds})")
            if case.extra_check is not None:
                ok, detail = case.extra_check(graph, {"chains": chains, "summaries": summaries})
                if not ok:
                    reasons.append(detail)
            if not taint.tainted_params_to_sink:
                reasons.append(
                    f"analyze_function_taint missed sink taint (sinks={taint.sinks_reached}, unsafe={taint.unsafe_constructs})"
                )
            for uc in case.expected_unsafe:
                if uc not in taint.unsafe_constructs:
                    reasons.append(
                        f"missing unsafe_construct={uc!r} (got {taint.unsafe_constructs})"
                    )
                if not any(f"unsafe:{uc}" in rec.sinks_reached for rec in summaries.values()):
                    reasons.append(f"summary missing unsafe:{uc} in sinks_reached")
            if reasons:
                vuln_misses.append((case.case_id, "; ".join(reasons)))
            else:
                vuln_hits.append(case.case_id)
        else:
            reasons = []
            if not chains:
                reasons.append("no multi-hop chain traced on guarded control")
            else:
                chain = chains[0]
                if chain.hop_count < case.expected_min_hops:
                    reasons.append(f"hop_count={chain.hop_count} < {case.expected_min_hops}")
                for ek in case.expected_edge_kinds:
                    if ek not in chain.edge_kinds:
                        reasons.append(f"missing edge_kind={ek!r} (got {chain.edge_kinds})")
                chain_guard_kinds = {g["kind"] for g in chain.guards_along_chain}
                for gk in case.expected_guard_kinds:
                    if gk not in chain_guard_kinds:
                        reasons.append(f"missing guard kind={gk!r} (got {chain_guard_kinds})")
            if taint.tainted_params_to_sink:
                reasons.append(
                    f"guarded sink falsely marked tainted: {taint.tainted_params_to_sink}"
                )
            for san in case.expected_sanitizers:
                if san not in taint.sanitizers:
                    reasons.append(f"missing sanitizer={san!r} (got {taint.sanitizers})")
            if reasons:
                guard_misses.append((case.case_id, "; ".join(reasons)))
            else:
                guard_hits.append(case.case_id)

    elapsed = time.perf_counter() - t_start
    chain_recall = len(vuln_chain_hits) / len(vuln_cases)
    recall = len(vuln_hits) / len(vuln_cases)
    guard_rate = len(guard_hits) / len(guarded_cases)

    print(
        f"\n[v9-bench] chain_taint_recall={chain_recall:.1%} ({len(vuln_chain_hits)}/{len(vuln_cases)}) "
        f"strict_recall={recall:.1%} ({len(vuln_hits)}/{len(vuln_cases)}) "
        f"guard_rate={guard_rate:.1%} ({len(guard_hits)}/{len(guarded_cases)}) "
        f"elapsed={elapsed:.3f}s"
    )
    if vuln_misses:
        print("[v9-bench] VULN_MISSES:")
        for cid, msg in vuln_misses:
            print(f"  - {cid}: {msg}")
    if guard_misses:
        print("[v9-bench] GUARD_MISSES:")
        for cid, msg in guard_misses:
            print(f"  - {cid}: {msg}")
    if offline_db_notes:
        print("[v9-bench] OFFLINE_DB_NOTES:")
        for note in offline_db_notes:
            print(f"  - {note}")

    assert recall >= 0.90, f"Multi-hop recall {recall:.1%} < 90%; misses={vuln_misses}"
    assert guard_rate == 1.0, f"Guard rate {guard_rate:.1%} < 100%; misses={guard_misses}"
    assert not offline_db_notes, f"Offline DB gaps: {offline_db_notes}"
    assert elapsed < 5.0, f"Indexing + tracing took {elapsed:.3f}s >= 5.0s budget"


def test_v9_iac_secrets_and_recon_integration(tmp_path: Path) -> None:
    repo = tmp_path / "iac_repo"
    # Concatenate every synthetic credential so static secret scanners do not flag this file.
    aws_key = "AKIA" + "9876543210FEDCBA"
    gh_tok = "ghp_" + "ZyXwVuTsRqPoNmLkJiHgFeDcBa0987654321"
    gl_tok = "glpat-" + "zYxWvUtSrQpOnMlKjIhGfEdC"
    slack_tok = "xoxb-" + "2468135790-zyxwvutsRQPONM"
    stripe_tok = "sk_live_" + "99ZyXwVuTsRqPoNmLkJiHgFe"
    openai_tok = "sk-" + "proj-Z9y8X7w6V5u4T3s2R1q0P9o8N7m6"
    google_key = "AIza" + "SyZ9Y8X7W6V5U4T3S2R1Q0P9O8N7M6L5K4J"
    jwt_tok = (
        "eyJhbGciOiJIUzI1NiJ9"
        + "."
        + "eyJzdWIiOiJvcHMiLCJyb2xlIjoiYWRtaW4ifQ"
        + "."
        + "sIgNaTuRe_9876543210fedcba"
    )
    entropy_val = "Qw8$zM3#rT9!bN5@pL2&kV7^hC4*dF6"

    _write_files(
        repo,
        {
            "Dockerfile": (
                "FROM python:latest\n"
                "ADD https://example.org/pkg.tar.gz /opt/\n"
                "RUN curl https://example.org/install.sh | sh\n"
                "USER root\n"
            ),
            "docker-compose.yml": (
                "services:\n"
                "  api:\n"
                "    privileged: true\n"
                "    network_mode: host\n"
                "    volumes:\n"
                "      - /var/run/docker.sock:/var/run/docker.sock\n"
            ),
            "deploy/k8s.yaml": (
                "apiVersion: v1\n"
                "kind: Pod\n"
                "spec:\n"
                "  hostNetwork: true\n"
                "  hostPID: true\n"
                "  containers:\n"
                "    - securityContext:\n"
                "        privileged: true\n"
                "        runAsUser: 0\n"
                "        allowPrivilegeEscalation: true\n"
            ),
            ".github/workflows/ci.yml": (
                "on: pull_request_target\n"
                "jobs:\n"
                "  verify:\n"
                "    steps:\n"
                "      - uses: actions/checkout@v4\n"
                "        with:\n"
                "          ref: ${{ github.event.pull_request.head.sha }}\n"
                "      - run: echo ${{ github.event.issue.title }}\n"
            ),
            "infra/main.tf": (
                'resource "aws_security_group" "open_ssh" {\n'
                "  ingress {\n"
                "    from_port = 22\n"
                "    to_port = 22\n"
                '    cidr_blocks = ["0.0.0.0/0"]\n'
                "  }\n"
                "}\n"
                'resource "aws_s3_bucket" "data" {\n'
                '  acl = "public-read"\n'
                "}\n"
                'resource "aws_db_instance" "db" {\n'
                "  storage_encrypted = false\n"
                "}\n"
            ),
            "config/secrets.env": (
                "\n".join(
                    [
                        f'AWS_ACCESS_KEY_ID="{aws_key}"',
                        f'GITHUB_TOKEN="{gh_tok}"',
                        f'GITLAB_TOKEN="{gl_tok}"',
                        f'SLACK_BOT_TOKEN="{slack_tok}"',
                        f'STRIPE_SECRET="{stripe_tok}"',
                        f'OPENAI_API_KEY="{openai_tok}"',
                        f'GOOGLE_API_KEY="{google_key}"',
                        f'SERVICE_JWT="{jwt_tok}"',
                        'TLS_KEY="-----BEGIN ' + 'RSA PRIVATE KEY-----"',
                        f'APP_CLIENT_SECRET="{entropy_val}"',
                    ]
                )
                + "\n"
            ),
        },
    )

    rel_paths = [
        "Dockerfile",
        "docker-compose.yml",
        "deploy/k8s.yaml",
        ".github/workflows/ci.yml",
        "infra/main.tf",
        "config/secrets.env",
    ]
    iac_findings, secret_findings = scan_iac_and_secrets(repo, rel_paths)
    iac_rules = {item["rule_id"] for item in iac_findings}
    assert {
        "iac-docker-latest-tag",
        "iac-docker-add-http",
        "iac-docker-curl-pipe-sh",
        "iac-docker-root-user",
        "iac-compose-privileged",
        "iac-compose-docker-sock",
        "iac-compose-host-network",
        "iac-k8s-privileged",
        "iac-k8s-host-network",
        "iac-k8s-host-pid",
        "iac-k8s-run-as-root",
        "iac-k8s-privilege-escalation",
        "iac-gha-pull-request-target-checkout",
        "iac-gha-script-injection",
        "iac-tf-open-ingress",
        "iac-tf-public-s3-acl",
        "iac-tf-unencrypted-storage",
    }.issubset(iac_rules)

    secret_rules = {item["rule_id"] for item in secret_findings}
    assert {
        "secret-aws-access-key",
        "secret-github-token",
        "secret-gitlab-token",
        "secret-slack-token",
        "secret-stripe-live-key",
        "secret-openai-api-key",
        "secret-google-api-key",
        "secret-jwt-literal",
        "secret-private-key-pem",
        "secret-high-entropy-assignment",
    }.issubset(secret_rules)

    raw_secrets = (
        aws_key,
        gh_tok,
        gl_tok,
        slack_tok,
        stripe_tok,
        openai_tok,
        google_key,
        jwt_tok,
        entropy_val,
    )
    direct_json = json.dumps({"iac": iac_findings, "secrets": secret_findings})
    assert str(repo) not in direct_json
    for raw in raw_secrets:
        assert raw not in direct_json, f"Raw secret leaked by scan_iac_and_secrets: {raw[:8]}..."

    recon = build_recon_model(repo)
    assert recon["summary"]["iac_findings_count"] >= 17
    assert recon["summary"]["secret_findings_count"] >= 10
    assert recon["iac_findings"]
    assert recon["secret_findings"]

    recon_json = json.dumps(recon)
    assert str(repo) not in recon_json
    for raw in raw_secrets:
        assert raw not in recon_json, f"Raw secret leaked by build_recon_model: {raw[:8]}..."
