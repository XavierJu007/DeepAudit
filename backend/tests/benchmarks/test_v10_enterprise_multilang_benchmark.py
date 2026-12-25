"""25-case enterprise multi-language v10 call-chain precision/recall benchmark.

Covers 5 enterprise ecosystems (20 vulnerable multi-hop chains + 5 guarded
negative controls):
- Go (6 cases): Echo route + middleware -> db.Raw, Chi r.Route -> os.Open /
  http.ServeFile, Fiber route -> exec.Command, gRPC Register*Server +
  UnaryInterceptor -> SSRF sink, anonymous go func() / errgroup.Go -> sink
  (async_task), and guarded negative control (db.QueryContext + filepath.Clean).
- Python (5 cases): FastAPI include_router(..., dependencies=[Depends(...)]) +
  sink, Django Signal @receiver(post_save) -> subprocess, DRF ViewSet action +
  SQLi sink, asyncio.create_task -> SSRF sink, and guarded negative control
  (DRF permission_classes + parameterized SQL / shlex allowlist).
- TypeScript / Node (5 cases): Next.js "use server" Server Action -> exec sink,
  NestJS constructor DI -> SQLi sink, NestJS EventEmitter2 @OnEvent <-> emit,
  BullMQ queue.add -> @Process/Worker, and guarded negative control (NestJS
  @UseGuards + Zod + parameterized Prisma/SQL query).
- PHP (5 cases): ThinkPHP Route::post -> Db::query/whereRaw, Laravel
  Job::dispatch -> Job::handle, Laravel Event::listen/event(new ...) ->
  Listener::handle, Laravel Controller $this->middleware(...) -> handler, and
  guarded negative control (prepared binding + basename/allowlist).
- Java (4 cases): Spring AOP @Pointcut + @Before("pointcut()") @DataScope chain,
  parameter-bound @Before("@annotation(ann)") chain, Quartz JobBuilder.newJob ->
  AbstractQuartzJob.execute -> doExecute 6-hop chain, and guarded negative
  control (whitelist + PreparedStatement).

CLI usage (for Wave 4 scorecard recording):
    cd backend && ./.venv/bin/python \
        tests/benchmarks/test_v10_enterprise_multilang_benchmark.py \
        --write-scorecard ../benchmarks/results/v10_accuracy_scorecard.md
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Allow running directly as a CLI script (`python tests/benchmarks/test_v10_...py`).
_BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.services.audit_engine.call_chain_engine import CallSupergraph  # noqa: E402
from app.services.audit_engine.intelligence import CodeIndex  # noqa: E402
from app.services.audit_engine.taint_flow_multilang import analyze_function_taint  # noqa: E402


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


@dataclass(frozen=True)
class EnterpriseBenchmarkCase:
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
    expected_builtin_sink: tuple[str, str] | None = None
    forbidden_builtin_sink: tuple[str, str] | None = None
    require_auto_entrypoint: bool = False
    check_sink_taint: bool = True
    extra_check: Callable[[CallSupergraph, dict[str, Any]], tuple[bool, str]] | None = None
    notes: tuple[str, ...] = field(default_factory=tuple)


def _check_edge_present(
    graph: CallSupergraph,
    src_symbol: str,
    src_file: str,
    edge_kind: str,
    dst_file: str | None = None,
    detail_substr: str | None = None,
) -> tuple[bool, str]:
    trace = graph.trace_symbol(src_symbol, src_file, direction="outgoing", max_hops=4)
    if not trace.get("found"):
        return False, f"symbol {src_file}:{src_symbol} not found in supergraph"
    if edge_kind not in trace["edge_kinds"]:
        return (
            False,
            f"expected edge_kind={edge_kind!r} from {src_file}:{src_symbol}, got {trace['edge_kinds']}",
        )
    if dst_file is not None and not any(n["file_path"] == dst_file for n in trace["nodes"]):
        return (
            False,
            f"expected dst_file={dst_file!r} from {src_file}:{src_symbol}, "
            f"got {[n['file_path'] for n in trace['nodes']]}",
        )
    if detail_substr is not None:
        matching_edges = [
            e
            for e in trace["edges"]
            if e["edge_kind"] == edge_kind
            and detail_substr.lower() in str(e.get("detail") or "").lower()
        ]
        if not matching_edges:
            return (
                False,
                f"expected edge_kind={edge_kind!r} detail containing {detail_substr!r} "
                f"from {src_file}:{src_symbol}, got {[e.get('detail') for e in trace['edges']]}",
            )
    return True, ""


def _check_any_edge_kind_present(
    graph: CallSupergraph,
    src_symbol: str,
    src_file: str,
    edge_kinds: tuple[str, ...],
    dst_file: str | None = None,
) -> tuple[bool, str]:
    trace = graph.trace_symbol(src_symbol, src_file, direction="outgoing", max_hops=4)
    if not trace.get("found"):
        return False, f"symbol {src_file}:{src_symbol} not found in supergraph"
    if not any(ek in trace["edge_kinds"] for ek in edge_kinds):
        return (
            False,
            f"expected one of edge_kinds={edge_kinds!r} from {src_file}:{src_symbol}, "
            f"got {trace['edge_kinds']}",
        )
    if dst_file is not None and not any(n["file_path"] == dst_file for n in trace["nodes"]):
        return (
            False,
            f"expected dst_file={dst_file!r} from {src_file}:{src_symbol}, "
            f"got {[n['file_path'] for n in trace['nodes']]}",
        )
    return True, ""


def _build_v10_cases() -> list[EnterpriseBenchmarkCase]:
    cases: list[EnterpriseBenchmarkCase] = []

    # ==================================================================
    # 1. GO (6 cases: 5 vulnerable + 1 guarded negative control)
    # ==================================================================

    # 1.1 Go: Echo route + auth middleware -> db.Raw SQLi
    go_echo_sink_src = (
        "package repo\n"
        "type RawDB interface {\n"
        "    Raw(sql string) any\n"
        "}\n"
        "func QueryOrderRaw(db RawDB, sql string) any {\n"
        "    return db.Raw(sql)\n"
        "}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="go_vuln_echo_middleware_db_raw",
            family="go",
            language="go",
            is_vulnerable=True,
            expected_min_hops=3,
            files={
                "cmd/server/routes.go": (
                    "package server\n"
                    'import "github.com/labstack/echo/v4"\n'
                    'import "example.com/shop/middleware"\n'
                    'import "example.com/shop/service"\n'
                    "func RegisterEchoRoutes(e *echo.Echo) {\n"
                    "    e.Use(middleware.AuditRequest)\n"
                    '    api := e.Group("/api", middleware.RequireTenant)\n'
                    '    api.GET("/orders", GetOrderHandler)\n'
                    "}\n"
                    "func GetOrderHandler(c echo.Context) error {\n"
                    '    code := c.QueryParam("code")\n'
                    "    service.FindOrder(code)\n"
                    "    return nil\n"
                    "}\n"
                ),
                "middleware/auth.go": (
                    "package middleware\n"
                    'import "github.com/labstack/echo/v4"\n'
                    "func AuditRequest(next echo.HandlerFunc) echo.HandlerFunc {\n"
                    "    return next\n"
                    "}\n"
                    "func RequireTenant(next echo.HandlerFunc) echo.HandlerFunc {\n"
                    "    return next\n"
                    "}\n"
                ),
                "service/order_service.go": (
                    "package service\n"
                    'import "fmt"\n'
                    'import "example.com/shop/repo"\n'
                    "func FindOrder(code string) any {\n"
                    "    sql := fmt.Sprintf(\"SELECT * FROM orders WHERE code = '%s'\", code)\n"
                    "    return repo.QueryOrderRaw(nil, sql)\n"
                    "}\n"
                ),
                "repo/order_repo.go": go_echo_sink_src,
            },
            entrypoint={
                "file_path": "cmd/server/routes.go",
                "line": 10,
                "symbol": "GetOrderHandler",
            },
            sink={
                "file_path": "repo/order_repo.go",
                "line": 6,
                "pattern_id": "ast-sql_exec",
                "cwe_id": "CWE-89",
                "severity": "high",
            },
            sink_source=go_echo_sink_src,
            sink_params=["db", "sql"],
            expected_builtin_sink=("repo/order_repo.go", "ast-sql_exec"),
            require_auto_entrypoint=True,
            check_sink_taint=False,  # db.Raw is verified via builtin sink + CallSupergraph summary
            extra_check=lambda g, _ctx: _check_edge_present(
                g, "GetOrderHandler", "cmd/server/routes.go", "middleware", "middleware/auth.go"
            ),
        )
    )

    # 1.2 Go: Chi r.Route -> os.Open / http.ServeFile path traversal
    go_chi_sink_src = (
        "package infra\n"
        'import (\n    "net/http"\n    "os"\n)\n'
        "func ServeDocument(w http.ResponseWriter, r *http.Request, targetPath string) error {\n"
        "    f, err := os.Open(targetPath)\n"
        "    if err != nil {\n"
        "        return err\n"
        "    }\n"
        "    defer f.Close()\n"
        "    http.ServeFile(w, r, targetPath)\n"
        "    return nil\n"
        "}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="go_vuln_chi_route_path_traversal",
            family="go",
            language="go",
            is_vulnerable=True,
            expected_min_hops=3,
            files={
                "router/chi_routes.go": (
                    "package router\n"
                    'import "github.com/go-chi/chi/v5"\n'
                    'import "example.com/docs/middleware"\n'
                    'import "example.com/docs/handler"\n'
                    "func MountChiRouter() *chi.Mux {\n"
                    "    r := chi.NewRouter()\n"
                    '    r.Route("/files", func(r chi.Router) {\n'
                    '        r.With(middleware.TraceRequest).Get("/download", handler.DownloadDoc)\n'
                    "    })\n"
                    "    return r\n"
                    "}\n"
                ),
                "middleware/trace.go": (
                    "package middleware\n"
                    'import "net/http"\n'
                    "func TraceRequest(next http.Handler) http.Handler {\n"
                    "    return next\n"
                    "}\n"
                ),
                "handler/file_handler.go": (
                    "package handler\n"
                    'import "net/http"\n'
                    'import "example.com/docs/service"\n'
                    "func DownloadDoc(w http.ResponseWriter, r *http.Request) {\n"
                    '    name := r.URL.Query().Get("name")\n'
                    "    service.LoadDocument(w, r, name)\n"
                    "}\n"
                ),
                "service/storage_service.go": (
                    "package service\n"
                    'import "net/http"\n'
                    'import "example.com/docs/infra"\n'
                    "func LoadDocument(w http.ResponseWriter, r *http.Request, name string) error {\n"
                    '    fullPath := "/var/data/docs/" + name\n'
                    "    return infra.ServeDocument(w, r, fullPath)\n"
                    "}\n"
                ),
                "infra/file_reader.go": go_chi_sink_src,
            },
            entrypoint={
                "file_path": "handler/file_handler.go",
                "line": 4,
                "symbol": "DownloadDoc",
            },
            sink={
                "file_path": "infra/file_reader.go",
                "line": 7,
                "pattern_id": "ast-path_io",
                "cwe_id": "CWE-22",
                "severity": "high",
            },
            sink_source=go_chi_sink_src,
            sink_params=["w", "r", "targetPath"],
            expected_builtin_sink=("infra/file_reader.go", "ast-path_io"),
            require_auto_entrypoint=True,
            extra_check=lambda g, _ctx: _check_edge_present(
                g, "DownloadDoc", "handler/file_handler.go", "middleware", "middleware/trace.go"
            ),
        )
    )

    # 1.3 Go: Fiber route -> exec.Command
    go_fiber_sink_src = (
        "package infra\n"
        'import "os/exec"\n'
        "func ExecDiagnostic(cmd string) ([]byte, error) {\n"
        '    return exec.Command("sh", "-c", cmd).Output()\n'
        "}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="go_vuln_fiber_exec_command",
            family="go",
            language="go",
            is_vulnerable=True,
            expected_min_hops=3,
            files={
                "api/fiber_app.go": (
                    "package api\n"
                    'import "github.com/gofiber/fiber/v2"\n'
                    'import "example.com/ops/middleware"\n'
                    'import "example.com/ops/service"\n'
                    "func SetupFiberApp() *fiber.App {\n"
                    "    app := fiber.New()\n"
                    "    app.Use(middleware.AttachRequestID)\n"
                    '    ops := app.Group("/ops")\n'
                    '    ops.Post("/ping", PingHostHandler)\n'
                    "    return app\n"
                    "}\n"
                    "func PingHostHandler(c *fiber.Ctx) error {\n"
                    '    host := c.Query("host")\n'
                    "    service.RunHostDiag(host)\n"
                    "    return nil\n"
                    "}\n"
                ),
                "middleware/request_id.go": (
                    "package middleware\n"
                    'import "github.com/gofiber/fiber/v2"\n'
                    "func AttachRequestID(c *fiber.Ctx) error {\n"
                    "    return c.Next()\n"
                    "}\n"
                ),
                "service/diag_service.go": (
                    "package service\n"
                    'import "example.com/ops/infra"\n'
                    "func RunHostDiag(host string) ([]byte, error) {\n"
                    '    return infra.ExecDiagnostic("ping -c 1 " + host)\n'
                    "}\n"
                ),
                "infra/shell_runner.go": go_fiber_sink_src,
            },
            entrypoint={
                "file_path": "api/fiber_app.go",
                "line": 12,
                "symbol": "PingHostHandler",
            },
            sink={
                "file_path": "infra/shell_runner.go",
                "line": 4,
                "pattern_id": "ast-cmd_exec",
                "cwe_id": "CWE-78",
                "severity": "critical",
            },
            sink_source=go_fiber_sink_src,
            sink_params=["cmd"],
            expected_builtin_sink=("infra/shell_runner.go", "ast-cmd_exec"),
            require_auto_entrypoint=True,
            extra_check=lambda g, _ctx: _check_edge_present(
                g,
                "PingHostHandler",
                "api/fiber_app.go",
                "middleware",
                "middleware/request_id.go",
            ),
        )
    )

    # 1.4 Go: gRPC Register*Server + UnaryInterceptor -> handler sink
    go_grpc_sink_src = (
        "package infra\n"
        'import "net/http"\n'
        "func FetchWebhook(targetUrl string) (*http.Response, error) {\n"
        "    return http.Get(targetUrl)\n"
        "}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="go_vuln_grpc_interceptor_ssrf",
            family="go",
            language="go",
            is_vulnerable=True,
            expected_min_hops=3,
            files={
                "cmd/grpc_server.go": (
                    "package main\n"
                    'import "google.golang.org/grpc"\n'
                    'import "example.com/hooks/interceptors"\n'
                    'import "example.com/hooks/rpc"\n'
                    'import "example.com/hooks/pb"\n'
                    "func StartGrpcServer() *grpc.Server {\n"
                    "    s := grpc.NewServer(\n"
                    "        grpc.UnaryInterceptor(interceptors.UnaryAuditInterceptor),\n"
                    "    )\n"
                    "    pb.RegisterWebhookServiceServer(s, &rpc.WebhookServer{})\n"
                    "    return s\n"
                    "}\n"
                ),
                "interceptors/audit_interceptor.go": (
                    "package interceptors\n"
                    'import "context"\n'
                    'import "google.golang.org/grpc"\n'
                    "func UnaryAuditInterceptor(\n"
                    "    ctx context.Context,\n"
                    "    req any,\n"
                    "    info *grpc.UnaryServerInfo,\n"
                    "    handler grpc.UnaryHandler,\n"
                    ") (any, error) {\n"
                    "    return handler(ctx, req)\n"
                    "}\n"
                ),
                "rpc/webhook_server.go": (
                    "package rpc\n"
                    'import "context"\n'
                    'import "example.com/hooks/service"\n'
                    "type WebhookServer struct{}\n"
                    "func (w *WebhookServer) TriggerHook(ctx context.Context, url string) error {\n"
                    "    return service.DispatchWebhook(url)\n"
                    "}\n"
                ),
                "service/fetcher.go": (
                    "package service\n"
                    'import "example.com/hooks/infra"\n'
                    "func DispatchWebhook(url string) error {\n"
                    "    _, err := infra.FetchWebhook(url)\n"
                    "    return err\n"
                    "}\n"
                ),
                "infra/http_client.go": go_grpc_sink_src,
            },
            entrypoint={
                "file_path": "rpc/webhook_server.go",
                "line": 5,
                "symbol": "TriggerHook",
            },
            sink={
                "file_path": "infra/http_client.go",
                "line": 4,
                "pattern_id": "ast-ssrf",
                "cwe_id": "CWE-918",
                "severity": "high",
            },
            sink_source=go_grpc_sink_src,
            sink_params=["targetUrl"],
            expected_builtin_sink=("infra/http_client.go", "ast-ssrf"),
            require_auto_entrypoint=True,
            extra_check=lambda g, _ctx: _check_edge_present(
                g,
                "TriggerHook",
                "rpc/webhook_server.go",
                "middleware",
                "interceptors/audit_interceptor.go",
            ),
        )
    )

    # 1.5 Go: anonymous go func() / errgroup.Go -> sink (async_task)
    go_async_sink_src = (
        "package infra\n"
        'import "os/exec"\n'
        "func RunExportScript(cmd string) error {\n"
        '    return exec.Command("sh", "-c", cmd).Run()\n'
        "}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="go_vuln_goroutine_errgroup_async",
            family="go",
            language="go",
            is_vulnerable=True,
            expected_min_hops=4,
            files={
                "api/export_routes.go": (
                    "package api\n"
                    'import "net/http"\n'
                    'import "example.com/batch/service"\n'
                    "func RegisterExportMux() {\n"
                    '    http.HandleFunc("/batch/export", StartBatchHandler)\n'
                    "}\n"
                    "func StartBatchHandler(w http.ResponseWriter, r *http.Request) {\n"
                    '    target := r.URL.Query().Get("target")\n'
                    "    service.RunBatchAsync(target)\n"
                    "}\n"
                ),
                "service/batch_runner.go": (
                    "package service\n"
                    'import "golang.org/x/sync/errgroup"\n'
                    'import "example.com/batch/worker"\n'
                    "func RunBatchAsync(target string) error {\n"
                    "    var g errgroup.Group\n"
                    "    g.Go(func() error {\n"
                    "        return worker.ProcessExport(target)\n"
                    "    })\n"
                    "    go func(t string) {\n"
                    "        _ = worker.ProcessExport(t)\n"
                    "    }(target)\n"
                    "    return g.Wait()\n"
                    "}\n"
                ),
                "worker/export_worker.go": (
                    "package worker\n"
                    'import "example.com/batch/infra"\n'
                    "func ProcessExport(target string) error {\n"
                    '    return infra.RunExportScript("tar -cf /tmp/out.tar " + target)\n'
                    "}\n"
                ),
                "infra/exec_util.go": go_async_sink_src,
            },
            entrypoint={
                "file_path": "api/export_routes.go",
                "line": 7,
                "symbol": "StartBatchHandler",
            },
            sink={
                "file_path": "infra/exec_util.go",
                "line": 4,
                "pattern_id": "ast-cmd_exec",
                "cwe_id": "CWE-78",
                "severity": "critical",
            },
            sink_source=go_async_sink_src,
            sink_params=["cmd"],
            expected_edge_kinds=("async_task",),
            expected_builtin_sink=("infra/exec_util.go", "ast-cmd_exec"),
            require_auto_entrypoint=True,
            extra_check=lambda g, _ctx: _check_edge_present(
                g,
                "RunBatchAsync",
                "service/batch_runner.go",
                "async_task",
                "worker/export_worker.go",
                detail_substr="approximate",
            ),
        )
    )

    # 1.6 Go: Guarded negative control (parameterized db.QueryContext + filepath.Clean prefix check)
    go_guarded_sink_src = (
        "package infra\n"
        'import (\n    "context"\n    "fmt"\n    "os"\n    "path/filepath"\n    "strings"\n)\n'
        "func ReadSafeDoc(ctx context.Context, db any, id string, rel string) (*os.File, error) {\n"
        '    db.QueryContext(ctx, "SELECT * FROM docs WHERE id = $1", id)\n'
        "    clean := filepath.Clean(rel)\n"
        '    if !strings.HasPrefix(clean, "/srv/docs/") {\n'
        '        return nil, fmt.Errorf("Forbidden")\n'
        "    }\n"
        "    return os.Open(clean)\n"
        "}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="go_guarded_querycontext_filepath_clean",
            family="go",
            language="go",
            is_vulnerable=False,
            expected_min_hops=3,
            files={
                "api/doc_routes.go": (
                    "package api\n"
                    'import "context"\n'
                    'import "github.com/labstack/echo/v4"\n'
                    'import "example.com/docs/middleware"\n'
                    'import "example.com/docs/service"\n'
                    "func RegisterSafeDocs(e *echo.Echo) {\n"
                    "    e.Use(middleware.VerifyTokenMiddleware)\n"
                    '    e.GET("/docs", GetSafeDocHandler)\n'
                    "}\n"
                    "func GetSafeDocHandler(c echo.Context) error {\n"
                    '    id := c.QueryParam("id")\n'
                    '    rel := c.QueryParam("path")\n'
                    "    _, err := service.LoadSafeDoc(context.Background(), id, rel)\n"
                    "    return err\n"
                    "}\n"
                ),
                "middleware/auth.go": (
                    "package middleware\n"
                    'import "github.com/labstack/echo/v4"\n'
                    "func VerifyTokenMiddleware(next echo.HandlerFunc) echo.HandlerFunc {\n"
                    "    return func(c echo.Context) error {\n"
                    "        if !verify_token(c) {\n"
                    '            return echo.NewHTTPError(401, "Unauthorized")\n'
                    "        }\n"
                    "        return next(c)\n"
                    "    }\n"
                    "}\n"
                ),
                "service/doc_service.go": (
                    "package service\n"
                    'import "context"\n'
                    'import "os"\n'
                    'import "example.com/docs/infra"\n'
                    "func LoadSafeDoc(ctx context.Context, id string, rel string) (*os.File, error) {\n"
                    "    return infra.ReadSafeDoc(ctx, nil, id, rel)\n"
                    "}\n"
                ),
                "infra/safe_store.go": go_guarded_sink_src,
            },
            entrypoint={
                "file_path": "api/doc_routes.go",
                "line": 10,
                "symbol": "GetSafeDocHandler",
            },
            sink={
                "file_path": "infra/safe_store.go",
                "line": 15,
                "pattern_id": "ast-path_io",
                "cwe_id": "CWE-22",
                "severity": "medium",
            },
            sink_source=go_guarded_sink_src,
            sink_params=["ctx", "db", "id", "rel"],
            expected_guard_kinds=("auth_check",),
            expected_sanitizers=("parameterized_sql", "filepath.Clean", "realpath/commonpath"),
            forbidden_builtin_sink=("infra/safe_store.go", "ast-sql_exec"),
            require_auto_entrypoint=True,
        )
    )

    # ==================================================================
    # 2. PYTHON (5 cases: 4 vulnerable + 1 guarded negative control)
    # ==================================================================

    # 2.1 Python: FastAPI include_router(..., dependencies=[Depends(...)]) + sink
    py_fastapi_sink_src = (
        "import subprocess\n"
        "def run_renderer(cmd: str):\n"
        "    return subprocess.Popen(cmd, shell=True)\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="py_vuln_fastapi_include_router_depends",
            family="python",
            language="python",
            is_vulnerable=True,
            expected_min_hops=3,
            files={
                "app/main.py": (
                    "from fastapi import Depends, FastAPI\n"
                    "from app.deps.audit_dep import trace_request\n"
                    "from app.routers.reports import reports_router\n"
                    "app = FastAPI()\n"
                    "app.include_router(\n"
                    '    reports_router, prefix="/v1", dependencies=[Depends(trace_request)]\n'
                    ")\n"
                ),
                "app/deps/audit_dep.py": ("def trace_request():\n    return {'trace': True}\n"),
                "app/routers/reports.py": (
                    "from fastapi import APIRouter\n"
                    "from app.services.render_svc import render_document\n"
                    "reports_router = APIRouter()\n"
                    "@reports_router.post('/render')\n"
                    "def render_report(fmt: str):\n"
                    "    return render_document(fmt)\n"
                ),
                "app/services/render_svc.py": (
                    "from app.infra.shell import run_renderer\n"
                    "def render_document(fmt: str):\n"
                    "    cmd = f'pandoc -t {fmt} report.md'\n"
                    "    return run_renderer(cmd)\n"
                ),
                "app/infra/shell.py": py_fastapi_sink_src,
            },
            entrypoint={
                "file_path": "app/routers/reports.py",
                "line": 5,
                "symbol": "render_report",
            },
            sink={
                "file_path": "app/infra/shell.py",
                "line": 3,
                "pattern_id": "ast-cmd_exec",
                "cwe_id": "CWE-78",
                "severity": "critical",
            },
            sink_source=py_fastapi_sink_src,
            sink_params=["cmd"],
            expected_builtin_sink=("app/infra/shell.py", "ast-cmd_exec"),
            require_auto_entrypoint=True,
            extra_check=lambda g, _ctx: _check_any_edge_kind_present(
                g,
                "render_report",
                "app/routers/reports.py",
                ("middleware", "di_binding"),
                "app/deps/audit_dep.py",
            ),
        )
    )

    # 2.2 Python: Django Signal @receiver(post_save) -> subprocess
    py_django_signal_sink_src = (
        "import subprocess\n"
        "def dispatch_hook(note: str):\n"
        "    return subprocess.run(f'notify-send {note}', shell=True)\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="py_vuln_django_signal_post_save",
            family="python",
            language="python",
            is_vulnerable=True,
            expected_min_hops=3,
            files={
                "orders/urls.py": (
                    "from django.urls import path\n"
                    "from orders.views import create_order\n"
                    "urlpatterns = [path('orders/', create_order)]\n"
                ),
                "orders/models.py": (
                    "class Order:\n"
                    "    def __init__(self, note: str):\n"
                    "        self.note = note\n"
                    "    def save(self):\n"
                    "        return self\n"
                ),
                "orders/views.py": (
                    "from orders.models import Order\n"
                    "def create_order(request):\n"
                    "    order = Order(note=request.POST['note'])\n"
                    "    order.save()\n"
                    "    return order\n"
                ),
                "orders/signals.py": (
                    "from django.db.models.signals import post_save\n"
                    "from django.dispatch import receiver\n"
                    "from orders.models import Order\n"
                    "from orders.infra.notifier import dispatch_hook\n"
                    "@receiver(post_save, sender=Order)\n"
                    "def on_order_saved(sender, instance, **kwargs):\n"
                    "    return dispatch_hook(instance.note)\n"
                ),
                "orders/infra/notifier.py": py_django_signal_sink_src,
            },
            entrypoint={
                "file_path": "orders/views.py",
                "line": 2,
                "symbol": "create_order",
            },
            sink={
                "file_path": "orders/infra/notifier.py",
                "line": 3,
                "pattern_id": "ast-cmd_exec",
                "cwe_id": "CWE-78",
                "severity": "critical",
            },
            sink_source=py_django_signal_sink_src,
            sink_params=["note"],
            expected_edge_kinds=("event_topic",),
            expected_builtin_sink=("orders/infra/notifier.py", "ast-cmd_exec"),
            require_auto_entrypoint=True,
        )
    )

    # 2.3 Python: DRF ViewSet action + SQLi sink
    py_drf_sink_src = "def execute_raw_sql(cursor, sql: str):\n    return cursor.execute(sql)\n"
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="py_vuln_drf_viewset_action_sqli",
            family="python",
            language="python",
            is_vulnerable=True,
            expected_min_hops=3,
            files={
                "api/urls.py": (
                    "from django.urls import path\n"
                    "from api.views.invoices import InvoiceViewSet\n"
                    "urlpatterns = [\n"
                    "    path('invoices/', InvoiceViewSet.as_view({'post': 'create'})),\n"
                    "]\n"
                ),
                "api/views/invoices.py": (
                    "from rest_framework.viewsets import ViewSet\n"
                    "from services.invoice_service import search_invoices\n"
                    "class InvoiceViewSet(ViewSet):\n"
                    "    def create(self, request):\n"
                    "        code = request.data['code']\n"
                    "        return search_invoices(code)\n"
                ),
                "services/invoice_service.py": (
                    "from infra.db_exec import execute_raw_sql\n"
                    "def search_invoices(code: str):\n"
                    "    sql = f\"SELECT * FROM invoices WHERE code = '{code}'\"\n"
                    "    return execute_raw_sql(None, sql)\n"
                ),
                "infra/db_exec.py": py_drf_sink_src,
            },
            entrypoint={
                "file_path": "api/views/invoices.py",
                "line": 4,
                "symbol": "create",
            },
            sink={
                "file_path": "infra/db_exec.py",
                "line": 2,
                "pattern_id": "ast-sql_exec",
                "cwe_id": "CWE-89",
                "severity": "high",
            },
            sink_source=py_drf_sink_src,
            sink_params=["cursor", "sql"],
            expected_builtin_sink=("infra/db_exec.py", "ast-sql_exec"),
            require_auto_entrypoint=True,
        )
    )

    # 2.4 Python: asyncio.create_task -> SSRF sink
    py_asyncio_sink_src = (
        "import requests\ndef send_outbound(url: str):\n    return requests.get(url)\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="py_vuln_asyncio_create_task",
            family="python",
            language="python",
            is_vulnerable=True,
            expected_min_hops=4,
            files={
                "api/webhook_routes.py": (
                    "from fastapi import FastAPI\n"
                    "from services.webhook_dispatcher import enqueue_webhook\n"
                    "app = FastAPI()\n"
                    "@app.post('/webhooks')\n"
                    "async def trigger_webhook(url: str):\n"
                    "    return await enqueue_webhook(url)\n"
                ),
                "services/webhook_dispatcher.py": (
                    "import asyncio\n"
                    "from workers.async_fetcher import fetch_webhook_payload\n"
                    "async def enqueue_webhook(url: str):\n"
                    "    return asyncio.create_task(fetch_webhook_payload(url))\n"
                ),
                "workers/async_fetcher.py": (
                    "from infra.http_client import send_outbound\n"
                    "async def fetch_webhook_payload(url: str):\n"
                    "    return send_outbound(url)\n"
                ),
                "infra/http_client.py": py_asyncio_sink_src,
            },
            entrypoint={
                "file_path": "api/webhook_routes.py",
                "line": 5,
                "symbol": "trigger_webhook",
            },
            sink={
                "file_path": "infra/http_client.py",
                "line": 3,
                "pattern_id": "ast-ssrf",
                "cwe_id": "CWE-918",
                "severity": "high",
            },
            sink_source=py_asyncio_sink_src,
            sink_params=["url"],
            expected_edge_kinds=("async_task",),
            expected_builtin_sink=("infra/http_client.py", "ast-ssrf"),
            require_auto_entrypoint=True,
        )
    )

    # 2.5 Python: Guarded negative control (DRF permission_classes + parameterized query / shlex allowlist)
    py_guarded_sink_src = (
        "import shlex\n"
        "import subprocess\n"
        "def execute_safe_ops(cursor, fmt: str, item_id: str, cmd: str):\n"
        "    if fmt not in ('pdf', 'csv'):\n"
        "        raise ValueError('invalid format')\n"
        "    cursor.execute('SELECT * FROM exports WHERE id = %s', (item_id,))\n"
        "    args = shlex.split(cmd)\n"
        "    return subprocess.run(args, shell=False)\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="py_guarded_drf_permissions_and_shlex",
            family="python",
            language="python",
            is_vulnerable=False,
            expected_min_hops=3,
            files={
                "api/urls.py": (
                    "from django.urls import path\n"
                    "from api.views.safe_export import SafeExportViewSet\n"
                    "urlpatterns = [\n"
                    "    path('safe-export/', SafeExportViewSet.as_view({'post': 'create'})),\n"
                    "]\n"
                ),
                "api/views/safe_export.py": (
                    "from rest_framework.permissions import IsAdminUser, IsAuthenticated\n"
                    "from rest_framework.viewsets import ViewSet\n"
                    "from services.safe_export_svc import run_safe_export\n"
                    "class SafeExportViewSet(ViewSet):\n"
                    "    permission_classes = [IsAuthenticated, IsAdminUser]\n"
                    "    def create(self, request):\n"
                    "        return run_safe_export(request.data['fmt'], request.data['id'])\n"
                ),
                "services/safe_export_svc.py": (
                    "from infra.safe_runner import execute_safe_ops\n"
                    "def run_safe_export(fmt: str, item_id: str):\n"
                    "    return execute_safe_ops(None, fmt, item_id, 'echo ok')\n"
                ),
                "infra/safe_runner.py": py_guarded_sink_src,
            },
            entrypoint={
                "file_path": "api/views/safe_export.py",
                "line": 6,
                "symbol": "create",
            },
            sink={
                "file_path": "infra/safe_runner.py",
                "line": 8,
                "pattern_id": "py-subprocess-safe",
                "cwe_id": "CWE-78",
                "severity": "medium",
            },
            sink_source=py_guarded_sink_src,
            sink_params=["cursor", "fmt", "item_id", "cmd"],
            expected_guard_kinds=("auth_check", "sanitizer"),
            expected_sanitizers=("allowlist", "parameterized_sql", "shlex.split", "shell=False"),
            forbidden_builtin_sink=("infra/safe_runner.py", "ast-sql_exec"),
            require_auto_entrypoint=True,
        )
    )

    # ==================================================================
    # 3. TYPESCRIPT / NODE (5 cases: 4 vulnerable + 1 guarded control)
    # ==================================================================

    # 3.1 TS: Next.js "use server" Server Action -> exec sink
    ts_nextjs_sink_src = (
        "import * as child_process from 'child_process';\n"
        "export function execExportCmd(cmd: string): void {\n"
        "  child_process.exec(cmd);\n"
        "}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="ts_vuln_nextjs_server_action_exec",
            family="typescript",
            language="typescript",
            is_vulnerable=True,
            expected_min_hops=3,
            files={
                "app/components/ExportForm.tsx": (
                    "import { generateExportAction } from '../actions/exportAction';\n"
                    "export function submitExportForm(fmt: string): Promise<void> {\n"
                    "  return generateExportAction(fmt);\n"
                    "}\n"
                ),
                "app/actions/exportAction.ts": (
                    '"use server";\n'
                    "import { runExport } from '../../lib/services/exportService';\n"
                    "export async function generateExportAction(format: string): Promise<void> {\n"
                    "  runExport(format);\n"
                    "}\n"
                ),
                "lib/services/exportService.ts": (
                    "import { execExportCmd } from '../infra/shellRunner';\n"
                    "export function runExport(format: string): void {\n"
                    "  execExportCmd('convert ' + format);\n"
                    "}\n"
                ),
                "lib/infra/shellRunner.ts": ts_nextjs_sink_src,
            },
            entrypoint={
                "file_path": "app/actions/exportAction.ts",
                "line": 3,
                "symbol": "generateExportAction",
            },
            sink={
                "file_path": "lib/infra/shellRunner.ts",
                "line": 3,
                "pattern_id": "ast-cmd_exec",
                "cwe_id": "CWE-78",
                "severity": "critical",
            },
            sink_source=ts_nextjs_sink_src,
            sink_params=["cmd"],
            expected_builtin_sink=("lib/infra/shellRunner.ts", "ast-cmd_exec"),
            require_auto_entrypoint=True,
        )
    )

    # 3.2 TS: NestJS constructor DI + SQLi sink
    ts_nest_di_sink_src = (
        "export function runRawSql(db: any, sql: string): any {\n  return db.query(sql);\n}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="ts_vuln_nestjs_constructor_di_sqli",
            family="typescript",
            language="typescript",
            is_vulnerable=True,
            expected_min_hops=4,
            files={
                "src/users/users.controller.ts": (
                    "import { Controller, Get } from '@nestjs/common';\n"
                    "import { UsersService } from './users.service';\n"
                    "@Controller('users')\n"
                    "export class UsersController {\n"
                    "  constructor(private readonly usersService: UsersService) {}\n"
                    "  @Get('search')\n"
                    "  search(q: string): any {\n"
                    "    return this.usersService.findByQuery(q);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/users/users.service.ts": (
                    "import { Injectable } from '@nestjs/common';\n"
                    "import { UsersRepository } from '../repositories/users.repository';\n"
                    "@Injectable()\n"
                    "export class UsersService {\n"
                    "  constructor(private readonly repo: UsersRepository) {}\n"
                    "  findByQuery(q: string): any {\n"
                    "    return this.repo.searchRaw(q);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/repositories/users.repository.ts": (
                    "import { Injectable } from '@nestjs/common';\n"
                    "import { runRawSql } from '../db/rawQuery';\n"
                    "@Injectable()\n"
                    "export class UsersRepository {\n"
                    "  searchRaw(q: string): any {\n"
                    "    return runRawSql(null, `SELECT * FROM users WHERE name = '${q}'`);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/db/rawQuery.ts": ts_nest_di_sink_src,
            },
            entrypoint={
                "file_path": "src/users/users.controller.ts",
                "line": 7,
                "symbol": "search",
            },
            sink={
                "file_path": "src/db/rawQuery.ts",
                "line": 2,
                "pattern_id": "ast-sql_exec",
                "cwe_id": "CWE-89",
                "severity": "high",
            },
            sink_source=ts_nest_di_sink_src,
            sink_params=["db", "sql"],
            expected_edge_kinds=("di_binding",),
            expected_builtin_sink=("src/db/rawQuery.ts", "ast-sql_exec"),
            require_auto_entrypoint=True,
        )
    )

    # 3.3 TS: NestJS EventEmitter2 @OnEvent <-> emit
    ts_nest_event_sink_src = (
        "import * as child_process from 'child_process';\n"
        "export function runHookCmd(payload: string): any {\n"
        "  return child_process.execSync('notify ' + payload);\n"
        "}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="ts_vuln_nestjs_event_emitter2",
            family="typescript",
            language="typescript",
            is_vulnerable=True,
            expected_min_hops=4,
            files={
                "src/orders/orders.controller.ts": (
                    "import { Controller, Post } from '@nestjs/common';\n"
                    "import { OrdersService } from './orders.service';\n"
                    "@Controller('orders')\n"
                    "export class OrdersController {\n"
                    "  constructor(private readonly ordersService: OrdersService) {}\n"
                    "  @Post('dispatch')\n"
                    "  dispatch(payload: string): void {\n"
                    "    this.ordersService.createOrder(payload);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/orders/orders.service.ts": (
                    "import { Injectable } from '@nestjs/common';\n"
                    "import { EventEmitter2 } from '@nestjs/event-emitter';\n"
                    "@Injectable()\n"
                    "export class OrdersService {\n"
                    "  constructor(private readonly eventEmitter: EventEmitter2) {}\n"
                    "  createOrder(payload: string): void {\n"
                    "    this.eventEmitter.emit('order.created', payload);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/listeners/order.listener.ts": (
                    "import { Injectable } from '@nestjs/common';\n"
                    "import { OnEvent } from '@nestjs/event-emitter';\n"
                    "import { runHookCmd } from '../infra/cmd';\n"
                    "@Injectable()\n"
                    "export class OrderListener {\n"
                    "  @OnEvent('order.created')\n"
                    "  handleOrderCreated(payload: string): any {\n"
                    "    return runHookCmd(payload);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/infra/cmd.ts": ts_nest_event_sink_src,
            },
            entrypoint={
                "file_path": "src/orders/orders.controller.ts",
                "line": 7,
                "symbol": "dispatch",
            },
            sink={
                "file_path": "src/infra/cmd.ts",
                "line": 3,
                "pattern_id": "ast-cmd_exec",
                "cwe_id": "CWE-78",
                "severity": "critical",
            },
            sink_source=ts_nest_event_sink_src,
            sink_params=["payload"],
            expected_edge_kinds=("event_topic",),
            expected_builtin_sink=("src/infra/cmd.ts", "ast-cmd_exec"),
            require_auto_entrypoint=True,
        )
    )

    # 3.4 TS: BullMQ queue.add -> @Process / Worker
    ts_bullmq_sink_src = (
        "import * as child_process from 'child_process';\n"
        "export function execPdfTool(file: string): void {\n"
        "  child_process.exec('gs -sOutputFile=out.pdf ' + file);\n"
        "}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="ts_vuln_bullmq_queue_worker",
            family="typescript",
            language="typescript",
            is_vulnerable=True,
            expected_min_hops=4,
            files={
                "src/jobs/jobs.controller.ts": (
                    "import { Controller, Post } from '@nestjs/common';\n"
                    "import { JobsProducer } from './jobs.producer';\n"
                    "@Controller('jobs')\n"
                    "export class JobsController {\n"
                    "  constructor(private readonly producer: JobsProducer) {}\n"
                    "  @Post('pdf')\n"
                    "  enqueue(file: string): any {\n"
                    "    return this.producer.enqueuePdf(file);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/jobs/jobs.producer.ts": (
                    "import { Injectable } from '@nestjs/common';\n"
                    "@Injectable()\n"
                    "export class JobsProducer {\n"
                    "  private readonly pdfQueue: any;\n"
                    "  enqueuePdf(file: string): any {\n"
                    "    return this.pdfQueue.add('render-pdf', { file });\n"
                    "  }\n"
                    "}\n"
                ),
                "src/workers/pdf.processor.ts": (
                    "import { Process, Processor } from '@nestjs/bull';\n"
                    "import { execPdfTool } from '../infra/shell';\n"
                    "@Processor('pdf')\n"
                    "export class PdfProcessor {\n"
                    "  @Process('render-pdf')\n"
                    "  handleRenderPdf(job: any): void {\n"
                    "    execPdfTool(job.data.file);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/infra/shell.ts": ts_bullmq_sink_src,
            },
            entrypoint={
                "file_path": "src/jobs/jobs.controller.ts",
                "line": 7,
                "symbol": "enqueue",
            },
            sink={
                "file_path": "src/infra/shell.ts",
                "line": 3,
                "pattern_id": "ast-cmd_exec",
                "cwe_id": "CWE-78",
                "severity": "critical",
            },
            sink_source=ts_bullmq_sink_src,
            sink_params=["file"],
            expected_edge_kinds=("async_task",),
            expected_builtin_sink=("src/infra/shell.ts", "ast-cmd_exec"),
            require_auto_entrypoint=True,
        )
    )

    # 3.5 TS: Guarded negative control (NestJS @UseGuards + Zod + parameterized Prisma/SQL query)
    ts_guarded_sink_src = (
        "export function querySafeAccount(prisma: any, db: any, rawId: string): any {\n"
        "  const safeId = accountIdSchema.parse(rawId);\n"
        "  db.query('SELECT * FROM accounts WHERE id = $1', [safeId]);\n"
        "  return prisma.account.findUnique({ where: { id: safeId } });\n"
        "}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="ts_guarded_nestjs_useguards_zod_prisma",
            family="typescript",
            language="typescript",
            is_vulnerable=False,
            expected_min_hops=3,
            files={
                "src/guards/jwt-auth.guard.ts": (
                    "export class JwtAuthGuard {\n"
                    "  canActivate(ctx: any): boolean {\n"
                    "    if (!verify_token(ctx)) {\n"
                    "      throw new Error('Unauthorized');\n"
                    "    }\n"
                    "    return true;\n"
                    "  }\n"
                    "}\n"
                ),
                "src/accounts/accounts.controller.ts": (
                    "import { Controller, Get, UseGuards } from '@nestjs/common';\n"
                    "import { JwtAuthGuard } from '../guards/jwt-auth.guard';\n"
                    "import { AccountsService } from './accounts.service';\n"
                    "@Controller('accounts')\n"
                    "@UseGuards(JwtAuthGuard)\n"
                    "export class AccountsController {\n"
                    "  constructor(private readonly svc: AccountsService) {}\n"
                    "  @Get(':id')\n"
                    "  getAccount(id: string): any {\n"
                    "    return this.svc.findSafe(id);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/accounts/accounts.service.ts": (
                    "import { Injectable } from '@nestjs/common';\n"
                    "import { querySafeAccount } from '../infra/safePrismaRepo';\n"
                    "@Injectable()\n"
                    "export class AccountsService {\n"
                    "  findSafe(id: string): any {\n"
                    "    return querySafeAccount(null, null, id);\n"
                    "  }\n"
                    "}\n"
                ),
                "src/infra/safePrismaRepo.ts": ts_guarded_sink_src,
            },
            entrypoint={
                "file_path": "src/accounts/accounts.controller.ts",
                "line": 9,
                "symbol": "getAccount",
            },
            sink={
                "file_path": "src/infra/safePrismaRepo.ts",
                "line": 3,
                "pattern_id": "ts-sqli-safe",
                "cwe_id": "CWE-89",
                "severity": "medium",
            },
            sink_source=ts_guarded_sink_src,
            sink_params=["prisma", "db", "rawId"],
            expected_guard_kinds=("auth_check",),
            expected_sanitizers=("zod", "parameterized_sql"),
            forbidden_builtin_sink=("src/infra/safePrismaRepo.ts", "ast-sql_exec"),
            require_auto_entrypoint=True,
        )
    )

    # ==================================================================
    # 4. PHP (5 cases: 4 vulnerable + 1 guarded negative control)
    # ==================================================================

    # 4.1 PHP: ThinkPHP Route::post -> Db::query / whereRaw
    php_tp_sink_src = (
        "<?php\n"
        "function query_orders_raw($keyword) {\n"
        '    $sql = "SELECT * FROM orders WHERE title = \'" . $keyword . "\'";\n'
        '    Db::table("orders")->whereRaw("title = \'" . $keyword . "\'");\n'
        "    return Db::query($sql);\n"
        "}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="php_vuln_thinkphp_route_db_query",
            family="php",
            language="php",
            is_vulnerable=True,
            expected_min_hops=3,
            files={
                "route/app.php": (
                    "<?php\n"
                    "use think\\facade\\Route;\n"
                    "Route::post('orders/search', 'OrderController@search');\n"
                ),
                "app/controller/OrderController.php": (
                    "<?php\n"
                    "namespace app\\controller;\n"
                    "use app\\service\\OrderQueryService;\n"
                    "class OrderController {\n"
                    "    private OrderQueryService $orderService;\n"
                    "    public function __construct(OrderQueryService $orderService) {\n"
                    "        $this->orderService = $orderService;\n"
                    "    }\n"
                    "    public function search($keyword) {\n"
                    "        return $this->orderService->searchOrders($keyword);\n"
                    "    }\n"
                    "}\n"
                ),
                "app/service/OrderQueryService.php": (
                    "<?php\n"
                    "namespace app\\service;\n"
                    "require_once __DIR__ . '/../repository/OrderDb.php';\n"
                    "class OrderQueryService {\n"
                    "    public function searchOrders($keyword) {\n"
                    "        return query_orders_raw($keyword);\n"
                    "    }\n"
                    "}\n"
                ),
                "app/repository/OrderDb.php": php_tp_sink_src,
            },
            entrypoint={
                "file_path": "app/controller/OrderController.php",
                "line": 9,
                "symbol": "search",
            },
            sink={
                "file_path": "app/repository/OrderDb.php",
                "line": 5,
                "pattern_id": "ast-sql_exec",
                "cwe_id": "CWE-89",
                "severity": "high",
            },
            sink_source=php_tp_sink_src,
            sink_params=["$keyword"],
            expected_builtin_sink=("app/repository/OrderDb.php", "ast-sql_exec"),
            require_auto_entrypoint=True,
        )
    )

    # 4.2 PHP: Laravel Job::dispatch -> Job::handle
    php_laravel_job_sink_src = (
        "<?php\n"
        "function run_report_shell($fmt) {\n"
        "    return shell_exec('pdfgen --format ' . $fmt);\n"
        "}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="php_vuln_laravel_job_dispatch",
            family="php",
            language="php",
            is_vulnerable=True,
            expected_min_hops=3,
            files={
                "routes/web.php": (
                    "<?php\n"
                    "use App\\Http\\Controllers\\ReportController;\n"
                    "Route::post('/reports/build', [ReportController::class, 'trigger']);\n"
                ),
                "app/Http/Controllers/ReportController.php": (
                    "<?php\n"
                    "namespace App\\Http\\Controllers;\n"
                    "use App\\Jobs\\BuildReportJob;\n"
                    "class ReportController {\n"
                    "    public function trigger($fmt) {\n"
                    "        BuildReportJob::dispatch($fmt);\n"
                    "    }\n"
                    "}\n"
                ),
                "app/Jobs/BuildReportJob.php": (
                    "<?php\n"
                    "namespace App\\Jobs;\n"
                    "require_once __DIR__ . '/../Support/ShellExec.php';\n"
                    "class BuildReportJob {\n"
                    "    public function handle($fmt) {\n"
                    "        return run_report_shell($fmt);\n"
                    "    }\n"
                    "}\n"
                ),
                "app/Support/ShellExec.php": php_laravel_job_sink_src,
            },
            entrypoint={
                "file_path": "app/Http/Controllers/ReportController.php",
                "line": 5,
                "symbol": "trigger",
            },
            sink={
                "file_path": "app/Support/ShellExec.php",
                "line": 3,
                "pattern_id": "ast-cmd_exec",
                "cwe_id": "CWE-78",
                "severity": "critical",
            },
            sink_source=php_laravel_job_sink_src,
            sink_params=["$fmt"],
            expected_edge_kinds=("async_task",),
            expected_builtin_sink=("app/Support/ShellExec.php", "ast-cmd_exec"),
            require_auto_entrypoint=True,
        )
    )

    # 4.3 PHP: Laravel Event::listen / event(new ...) -> Listener::handle
    php_laravel_event_sink_src = (
        "<?php\nfunction read_uploaded_archive($path) {\n    return file_get_contents($path);\n}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="php_vuln_laravel_event_listen",
            family="php",
            language="php",
            is_vulnerable=True,
            expected_min_hops=3,
            files={
                "routes/api.php": (
                    "<?php\n"
                    "use App\\Http\\Controllers\\ImportController;\n"
                    "Route::post('/import', [ImportController::class, 'upload']);\n"
                ),
                "app/Providers/EventServiceProvider.php": (
                    "<?php\n"
                    "namespace App\\Providers;\n"
                    "use App\\Events\\ArchiveUploaded;\n"
                    "use App\\Listeners\\ExtractArchiveListener;\n"
                    "class EventServiceProvider {\n"
                    "    public function boot() {\n"
                    "        Event::listen(ArchiveUploaded::class, ExtractArchiveListener::class);\n"
                    "    }\n"
                    "}\n"
                ),
                "app/Events/ArchiveUploaded.php": (
                    "<?php\n"
                    "namespace App\\Events;\n"
                    "class ArchiveUploaded {\n"
                    "    public string $path;\n"
                    "    public function __construct(string $path) {\n"
                    "        $this->path = $path;\n"
                    "    }\n"
                    "}\n"
                ),
                "app/Http/Controllers/ImportController.php": (
                    "<?php\n"
                    "namespace App\\Http\\Controllers;\n"
                    "use App\\Events\\ArchiveUploaded;\n"
                    "class ImportController {\n"
                    "    public function upload($path) {\n"
                    "        event(new ArchiveUploaded($path));\n"
                    "    }\n"
                    "}\n"
                ),
                "app/Listeners/ExtractArchiveListener.php": (
                    "<?php\n"
                    "namespace App\\Listeners;\n"
                    "use App\\Events\\ArchiveUploaded;\n"
                    "require_once __DIR__ . '/../Support/FileOps.php';\n"
                    "class ExtractArchiveListener {\n"
                    "    public function handle(ArchiveUploaded $event) {\n"
                    "        return read_uploaded_archive($event->path);\n"
                    "    }\n"
                    "}\n"
                ),
                "app/Support/FileOps.php": php_laravel_event_sink_src,
            },
            entrypoint={
                "file_path": "app/Http/Controllers/ImportController.php",
                "line": 5,
                "symbol": "upload",
            },
            sink={
                "file_path": "app/Support/FileOps.php",
                "line": 3,
                "pattern_id": "ast-path_io",
                "cwe_id": "CWE-22",
                "severity": "high",
            },
            sink_source=php_laravel_event_sink_src,
            sink_params=["$path"],
            expected_edge_kinds=("event_topic",),
            expected_builtin_sink=("app/Support/FileOps.php", "ast-path_io"),
            require_auto_entrypoint=True,
        )
    )

    # 4.4 PHP: Laravel Controller $this->middleware(...) -> handler -> SQLi
    php_laravel_mw_sink_src = (
        "<?php\n"
        "function run_audit_sql($conn, $filter) {\n"
        '    return mysqli_query($conn, "SELECT * FROM logs WHERE tag = \'" . $filter . "\'");\n'
        "}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="php_vuln_laravel_controller_middleware",
            family="php",
            language="php",
            is_vulnerable=True,
            expected_min_hops=3,
            files={
                "routes/web.php": (
                    "<?php\n"
                    "use App\\Http\\Controllers\\AuditController;\n"
                    "Route::get('/audit/logs', [AuditController::class, 'index']);\n"
                ),
                "app/Http/Middleware/AuditRequestMiddleware.php": (
                    "<?php\n"
                    "namespace App\\Http\\Middleware;\n"
                    "class AuditRequestMiddleware {\n"
                    "    public function handle($request, $next) {\n"
                    "        return $next($request);\n"
                    "    }\n"
                    "}\n"
                ),
                "app/Http/Controllers/AuditController.php": (
                    "<?php\n"
                    "namespace App\\Http\\Controllers;\n"
                    "use App\\Http\\Middleware\\AuditRequestMiddleware;\n"
                    "use App\\Services\\AuditQueryService;\n"
                    "class AuditController {\n"
                    "    private AuditQueryService $svc;\n"
                    "    public function __construct(AuditQueryService $svc) {\n"
                    "        $this->svc = $svc;\n"
                    "        $this->middleware(AuditRequestMiddleware::class);\n"
                    "    }\n"
                    "    public function index($filter) {\n"
                    "        return $this->svc->queryLogs($filter);\n"
                    "    }\n"
                    "}\n"
                ),
                "app/Services/AuditQueryService.php": (
                    "<?php\n"
                    "namespace App\\Services;\n"
                    "require_once __DIR__ . '/../Support/DbRaw.php';\n"
                    "class AuditQueryService {\n"
                    "    public function queryLogs($filter) {\n"
                    "        return run_audit_sql(null, $filter);\n"
                    "    }\n"
                    "}\n"
                ),
                "app/Support/DbRaw.php": php_laravel_mw_sink_src,
            },
            entrypoint={
                "file_path": "app/Http/Controllers/AuditController.php",
                "line": 11,
                "symbol": "index",
            },
            sink={
                "file_path": "app/Support/DbRaw.php",
                "line": 3,
                "pattern_id": "ast-sql_exec",
                "cwe_id": "CWE-89",
                "severity": "high",
            },
            sink_source=php_laravel_mw_sink_src,
            sink_params=["$conn", "$filter"],
            expected_builtin_sink=("app/Support/DbRaw.php", "ast-sql_exec"),
            require_auto_entrypoint=True,
            extra_check=lambda g, _ctx: _check_edge_present(
                g,
                "index",
                "app/Http/Controllers/AuditController.php",
                "middleware",
                "app/Http/Middleware/AuditRequestMiddleware.php",
            ),
        )
    )

    # 4.5 PHP: Guarded negative control (prepared binding + basename / allowlist)
    php_guarded_sink_src = (
        "<?php\n"
        "function read_safe_doc($name) {\n"
        "    $safe = basename($name);\n"
        "    if (!in_array($safe, $ALLOWED_FILES, true)) {\n"
        "        throw new Exception('Forbidden');\n"
        "    }\n"
        "    Db::query('SELECT * FROM docs WHERE name = ?', [$safe]);\n"
        "    return file_get_contents('/srv/docs/' . $safe);\n"
        "}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="php_guarded_prepared_basename_allowlist",
            family="php",
            language="php",
            is_vulnerable=False,
            expected_min_hops=3,
            files={
                "routes/web.php": (
                    "<?php\n"
                    "use App\\Http\\Controllers\\SafeDocController;\n"
                    "Route::get('/safe-docs', [SafeDocController::class, 'show']);\n"
                ),
                "app/Http/Middleware/RequireAuthMiddleware.php": (
                    "<?php\n"
                    "namespace App\\Http\\Middleware;\n"
                    "class RequireAuthMiddleware {\n"
                    "    public function handle($request, $next) {\n"
                    "        if (!check_permission($request)) {\n"
                    "            throw new Exception('Forbidden');\n"
                    "        }\n"
                    "        return $next($request);\n"
                    "    }\n"
                    "}\n"
                ),
                "app/Http/Controllers/SafeDocController.php": (
                    "<?php\n"
                    "namespace App\\Http\\Controllers;\n"
                    "use App\\Http\\Middleware\\RequireAuthMiddleware;\n"
                    "use App\\Services\\SafeDocService;\n"
                    "class SafeDocController {\n"
                    "    private SafeDocService $svc;\n"
                    "    public function __construct(SafeDocService $svc) {\n"
                    "        $this->svc = $svc;\n"
                    "        $this->middleware(RequireAuthMiddleware::class);\n"
                    "    }\n"
                    "    public function show($name) {\n"
                    "        return $this->svc->load($name);\n"
                    "    }\n"
                    "}\n"
                ),
                "app/Services/SafeDocService.php": (
                    "<?php\n"
                    "namespace App\\Services;\n"
                    "require_once __DIR__ . '/../Support/SafeDocReader.php';\n"
                    "class SafeDocService {\n"
                    "    public function load($name) {\n"
                    "        return read_safe_doc($name);\n"
                    "    }\n"
                    "}\n"
                ),
                "app/Support/SafeDocReader.php": php_guarded_sink_src,
            },
            entrypoint={
                "file_path": "app/Http/Controllers/SafeDocController.php",
                "line": 11,
                "symbol": "show",
            },
            sink={
                "file_path": "app/Support/SafeDocReader.php",
                "line": 8,
                "pattern_id": "ast-path_io",
                "cwe_id": "CWE-22",
                "severity": "medium",
            },
            sink_source=php_guarded_sink_src,
            sink_params=["$name"],
            expected_guard_kinds=("auth_check",),
            expected_sanitizers=("basename", "allowlist", "parameterized_sql"),
            forbidden_builtin_sink=("app/Support/SafeDocReader.php", "ast-sql_exec"),
            require_auto_entrypoint=True,
        )
    )

    # ==================================================================
    # 5. JAVA (4 cases: 3 vulnerable + 1 guarded negative control)
    # ==================================================================

    # 5.1 Java: Spring AOP @Pointcut + @Before("pointcut()") @DataScope chain
    java_aop_sql_sink_src = (
        "public class SqlRunner {\n"
        "  public String execDataScope(Statement stmt, String sql) throws Exception {\n"
        "    return stmt.executeQuery(sql).toString();\n"
        "  }\n"
        "}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="java_vuln_spring_aop_pointcut_datascope",
            family="java",
            language="java",
            is_vulnerable=True,
            expected_min_hops=4,
            files={
                "mod-web/src/main/java/com/acme/web/DeptController.java": (
                    "package com.acme.web;\n"
                    "import org.springframework.web.bind.annotation.GetMapping;\n"
                    "import com.acme.svc.DeptService;\n"
                    "public class DeptController {\n"
                    "  private DeptService deptService;\n"
                    '  @GetMapping("/depts")\n'
                    "  public void list(String filter) {\n"
                    "    deptService.selectDepts(filter);\n"
                    "  }\n"
                    "}\n"
                ),
                "mod-svc/src/main/java/com/acme/svc/DeptService.java": (
                    "package com.acme.svc;\n"
                    "public class DeptService {\n"
                    '  @DataScope(deptAlias = "d")\n'
                    "  public void selectDepts(String filter) {}\n"
                    "}\n"
                ),
                "mod-fw/src/main/java/com/acme/fw/DataScopeAspect.java": (
                    "package com.acme.fw;\n"
                    "import com.acme.infra.SqlRunner;\n"
                    "@Aspect\n"
                    "public class DataScopeAspect {\n"
                    "  private SqlRunner sqlRunner;\n"
                    '  @Pointcut("@annotation(com.acme.ann.DataScope)")\n'
                    "  public void dataScopePointCut() {}\n"
                    '  @Before("dataScopePointCut()")\n'
                    "  public void doBefore(Object point, String filter) throws Exception {\n"
                    '    sqlRunner.execDataScope(null, "SELECT * FROM dept WHERE " + filter);\n'
                    "  }\n"
                    "}\n"
                ),
                "mod-infra/src/main/java/com/acme/infra/SqlRunner.java": (
                    "package com.acme.infra;\n" + java_aop_sql_sink_src
                ),
            },
            entrypoint={
                "file_path": "mod-web/src/main/java/com/acme/web/DeptController.java",
                "line": 7,
                "symbol": "list",
            },
            sink={
                "file_path": "mod-infra/src/main/java/com/acme/infra/SqlRunner.java",
                "line": 4,
                "pattern_id": "java-sqli-execute",
                "cwe_id": "CWE-89",
                "severity": "critical",
            },
            sink_source=java_aop_sql_sink_src,
            sink_params=["stmt", "sql"],
            expected_edge_kinds=("middleware",),
            require_auto_entrypoint=True,
        )
    )

    # 5.2 Java: Parameter-bound @Before("@annotation(ann)") chain
    java_aop_spel_sink_src = (
        "public class ExprEvaluator {\n"
        "  public Object evalTag(String expr) {\n"
        "    SpelExpressionParser parser = new SpelExpressionParser();\n"
        "    return parser.parseExpression(expr).getValue();\n"
        "  }\n"
        "}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="java_vuln_spring_aop_param_bound_annotation",
            family="java",
            language="java",
            is_vulnerable=True,
            expected_min_hops=4,
            files={
                "mod-web/src/main/java/com/acme/web/AuditController.java": (
                    "package com.acme.web;\n"
                    "import org.springframework.web.bind.annotation.PostMapping;\n"
                    "import com.acme.svc.AuditService;\n"
                    "public class AuditController {\n"
                    "  private AuditService auditService;\n"
                    '  @PostMapping("/audit/export")\n'
                    "  public void export(String expr) {\n"
                    "    auditService.exportAudit(expr);\n"
                    "  }\n"
                    "}\n"
                ),
                "mod-svc/src/main/java/com/acme/svc/AuditService.java": (
                    "package com.acme.svc;\n"
                    "public class AuditService {\n"
                    '  @LogTag(title = "audit")\n'
                    "  public void exportAudit(String expr) {}\n"
                    "}\n"
                ),
                "mod-fw/src/main/java/com/acme/fw/LogAspect.java": (
                    "package com.acme.fw;\n"
                    "import com.acme.infra.ExprEvaluator;\n"
                    "@Aspect\n"
                    "public class LogAspect {\n"
                    "  private ExprEvaluator exprEvaluator;\n"
                    '  @Before("@annotation(controllerLog)")\n'
                    "  public void doBeforeLog(Object point, LogTag controllerLog, String expr) {\n"
                    "    exprEvaluator.evalTag(expr);\n"
                    "  }\n"
                    "}\n"
                ),
                "mod-infra/src/main/java/com/acme/infra/ExprEvaluator.java": (
                    "package com.acme.infra;\n" + java_aop_spel_sink_src
                ),
            },
            entrypoint={
                "file_path": "mod-web/src/main/java/com/acme/web/AuditController.java",
                "line": 7,
                "symbol": "export",
            },
            sink={
                "file_path": "mod-infra/src/main/java/com/acme/infra/ExprEvaluator.java",
                "line": 5,
                "pattern_id": "ast-ssti",
                "cwe_id": "CWE-1336",
                "severity": "critical",
            },
            sink_source=java_aop_spel_sink_src,
            sink_params=["expr"],
            expected_edge_kinds=("middleware",),
            expected_builtin_sink=(
                "mod-infra/src/main/java/com/acme/infra/ExprEvaluator.java",
                "ast-ssti",
            ),
            require_auto_entrypoint=True,
        )
    )

    # 5.3 Java: Quartz JobBuilder.newJob -> AbstractQuartzJob.execute -> doExecute 6-hop chain
    java_quartz_sink_src = (
        "public class JobInvokeUtil {\n"
        "  public static void invokeMethod(String target) throws Exception {\n"
        '    Class.forName(target).getMethod("run").invoke(null);\n'
        "  }\n"
        "}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="java_vuln_quartz_6hop_reflection",
            family="java",
            language="java",
            is_vulnerable=True,
            expected_min_hops=6,
            files={
                "mod-web/src/main/java/com/acme/web/SysJobController.java": (
                    "package com.acme.web;\n"
                    "import org.springframework.web.bind.annotation.PostMapping;\n"
                    "import com.acme.svc.SysJobService;\n"
                    "public class SysJobController {\n"
                    "  private SysJobService sysJobService;\n"
                    '  @PostMapping("/job/add")\n'
                    "  public void add(Object scheduler, String target) {\n"
                    "    sysJobService.insertJob(scheduler, target);\n"
                    "  }\n"
                    "}\n"
                ),
                "mod-svc/src/main/java/com/acme/svc/SysJobService.java": (
                    "package com.acme.svc;\n"
                    "import com.acme.quartz.ScheduleUtils;\n"
                    "public class SysJobService {\n"
                    "  public void insertJob(Object scheduler, String target) {\n"
                    "    ScheduleUtils.createScheduleJob(scheduler, target);\n"
                    "  }\n"
                    "}\n"
                ),
                "mod-quartz/src/main/java/com/acme/quartz/ScheduleUtils.java": (
                    "package com.acme.quartz;\n"
                    "public class ScheduleUtils {\n"
                    "  private static Class<?> getQuartzJobClass(Object job) {\n"
                    "    return QuartzJobExecution.class;\n"
                    "  }\n"
                    "  public static void createScheduleJob(Object scheduler, Object job) {\n"
                    "    Class<?> jobClass = getQuartzJobClass(job);\n"
                    "    JobBuilder.newJob(jobClass).build();\n"
                    "    scheduler.scheduleJob(job);\n"
                    "  }\n"
                    "}\n"
                ),
                "mod-quartz/src/main/java/com/acme/quartz/AbstractQuartzJob.java": (
                    "package com.acme.quartz;\n"
                    "public abstract class AbstractQuartzJob implements Job {\n"
                    "  public void execute(Object ctx) throws Exception {\n"
                    "    doExecute(ctx);\n"
                    "  }\n"
                    "  protected abstract void doExecute(Object ctx) throws Exception;\n"
                    "}\n"
                ),
                "mod-quartz/src/main/java/com/acme/quartz/QuartzJobExecution.java": (
                    "package com.acme.quartz;\n"
                    "import com.acme.infra.JobInvokeUtil;\n"
                    "public class QuartzJobExecution extends AbstractQuartzJob {\n"
                    "  protected void doExecute(Object ctx) throws Exception {\n"
                    "    JobInvokeUtil.invokeMethod(String.valueOf(ctx));\n"
                    "  }\n"
                    "}\n"
                ),
                "mod-infra/src/main/java/com/acme/infra/JobInvokeUtil.java": (
                    "package com.acme.infra;\n" + java_quartz_sink_src
                ),
            },
            entrypoint={
                "file_path": "mod-web/src/main/java/com/acme/web/SysJobController.java",
                "line": 7,
                "symbol": "add",
            },
            sink={
                "file_path": "mod-infra/src/main/java/com/acme/infra/JobInvokeUtil.java",
                "line": 4,
                "pattern_id": "ast-code_eval",
                "cwe_id": "CWE-94",
                "severity": "critical",
            },
            sink_source=java_quartz_sink_src,
            sink_params=["target"],
            expected_edge_kinds=("async_task",),
            expected_builtin_sink=(
                "mod-infra/src/main/java/com/acme/infra/JobInvokeUtil.java",
                "ast-code_eval",
            ),
            require_auto_entrypoint=True,
        )
    )

    # 5.4 Java: Guarded negative control (whitelist + PreparedStatement)
    java_guarded_sink_src = (
        "public class JdbcRecordStore {\n"
        "  public String findRecord(Connection conn, String table, String id) throws Exception {\n"
        "    if (!ALLOWED_TABLES.contains(table)) {\n"
        '      throw new IllegalArgumentException("disallowed table");\n'
        "    }\n"
        '    PreparedStatement ps = conn.prepareStatement("SELECT * FROM records WHERE id = ?");\n'
        "    ps.setString(1, id);\n"
        "    return ps.executeQuery().toString();\n"
        "  }\n"
        "}\n"
    )
    cases.append(
        EnterpriseBenchmarkCase(
            case_id="java_guarded_whitelist_prepared_statement",
            family="java",
            language="java",
            is_vulnerable=False,
            expected_min_hops=4,
            files={
                "mod-web/src/main/java/com/acme/web/SafeRecordController.java": (
                    "package com.acme.web;\n"
                    "import org.springframework.security.access.prepost.PreAuthorize;\n"
                    "import org.springframework.web.bind.annotation.GetMapping;\n"
                    "import com.acme.svc.SafeRecordService;\n"
                    "public class SafeRecordController {\n"
                    "  private SafeRecordService recordService;\n"
                    "  @PreAuthorize(\"hasRole('ADMIN')\")\n"
                    '  @GetMapping("/records")\n'
                    "  public String getRecord(String table, String id) throws Exception {\n"
                    "    return recordService.lookup(table, id);\n"
                    "  }\n"
                    "}\n"
                ),
                "mod-svc/src/main/java/com/acme/svc/SafeRecordService.java": (
                    "package com.acme.svc;\n"
                    "import com.acme.domain.RecordStore;\n"
                    "public class SafeRecordService {\n"
                    "  private RecordStore recordStore;\n"
                    "  public String lookup(String table, String id) throws Exception {\n"
                    "    return recordStore.findRecord(null, table, id);\n"
                    "  }\n"
                    "}\n"
                ),
                "mod-domain/src/main/java/com/acme/domain/RecordStore.java": (
                    "package com.acme.domain;\n"
                    "public interface RecordStore {\n"
                    "  String findRecord(Object conn, String table, String id) throws Exception;\n"
                    "}\n"
                ),
                "mod-infra/src/main/java/com/acme/infra/JdbcRecordStore.java": (
                    "package com.acme.infra;\n"
                    "import com.acme.domain.RecordStore;\n"
                    "public class JdbcRecordStore implements RecordStore {\n"
                    "  public String findRecord(Object conn, String table, String id) throws Exception {\n"
                    "    if (!ALLOWED_TABLES.contains(table)) {\n"
                    '      throw new IllegalArgumentException("disallowed table");\n'
                    "    }\n"
                    '    PreparedStatement ps = conn.prepareStatement("SELECT * FROM records WHERE id = ?");\n'
                    "    ps.setString(1, id);\n"
                    "    return ps.executeQuery().toString();\n"
                    "  }\n"
                    "}\n"
                ),
            },
            entrypoint={
                "file_path": "mod-web/src/main/java/com/acme/web/SafeRecordController.java",
                "line": 9,
                "symbol": "getRecord",
            },
            sink={
                "file_path": "mod-infra/src/main/java/com/acme/infra/JdbcRecordStore.java",
                "line": 10,
                "pattern_id": "java-prepared-stmt",
                "cwe_id": "CWE-89",
                "severity": "medium",
            },
            sink_source=java_guarded_sink_src,
            sink_params=["conn", "table", "id"],
            expected_edge_kinds=("di_binding", "polymorphic_impl"),
            expected_guard_kinds=("auth_check", "sanitizer"),
            expected_sanitizers=("allowlist", "parameterized_sql"),
            forbidden_builtin_sink=(
                "mod-infra/src/main/java/com/acme/infra/JdbcRecordStore.java",
                "ast-sql_exec",
            ),
            require_auto_entrypoint=True,
        )
    )

    return cases


def _pick_target_chain(chains: list[Any], case: EnterpriseBenchmarkCase) -> Any | None:
    if not chains:
        return None
    ep_file = case.entrypoint["file_path"]
    ep_sym = str(case.entrypoint.get("symbol") or "")
    for ch in chains:
        if ch.entrypoint_file == ep_file and (not ep_sym or ep_sym in ch.entrypoint_label):
            return ch
    for ch in chains:
        if ch.entrypoint_file == ep_file:
            return ch
    return chains[0]


def run_v10_enterprise_benchmark(work_dir: Path | None = None) -> dict[str, Any]:
    """Run all 25 v10 enterprise cases and return deterministic JSON-serializable metrics."""
    cases = _build_v10_cases()
    temp_ctx = (
        tempfile.TemporaryDirectory(prefix="shadowlens_v10_bench_") if work_dir is None else None
    )
    base_dir = Path(temp_ctx.name) if temp_ctx is not None else work_dir
    assert base_dir is not None

    try:
        t_start = time.perf_counter()
        per_lang_counts: dict[str, dict[str, int]] = {}
        case_results: list[dict[str, Any]] = []
        tp = fn = tn = fp = 0

        for case in cases:
            lang_bucket = per_lang_counts.setdefault(
                case.family, {"total": 0, "tp": 0, "fn": 0, "tn": 0, "fp": 0}
            )
            lang_bucket["total"] += 1

            repo = base_dir / case.case_id
            _write_files(repo, case.files)

            with CodeIndex(repo) as index:
                index.build()
                graph = CallSupergraph.from_code_index(index)
                builtin_sinks = graph.discover_builtin_sinks(max_sinks=80)

                if case.require_auto_entrypoint:
                    chains = graph.trace_multi_hop_chains((), [case.sink], max_hops=10)
                else:
                    chains = graph.trace_multi_hop_chains(
                        [case.entrypoint], [case.sink], max_hops=10
                    )
                chain = _pick_target_chain(chains, case)
                summaries = graph.compute_compositional_summaries([chain]) if chain else {}
                packet = graph.build_call_chain_packet(chain, summaries) if chain else None

            taint = analyze_function_taint(case.language, case.sink_source, case.sink_params)
            issues: list[str] = []

            if case.expected_builtin_sink is not None:
                exp_file, exp_pat = case.expected_builtin_sink
                if not any(
                    s["file_path"] == exp_file and s["pattern_id"] == exp_pat for s in builtin_sinks
                ):
                    issues.append(
                        f"missing builtin sink ({exp_file}, {exp_pat}); "
                        f"got {[(s['file_path'], s['pattern_id']) for s in builtin_sinks]}"
                    )

            if case.forbidden_builtin_sink is not None:
                forb_file, forb_pat = case.forbidden_builtin_sink
                if any(
                    s["file_path"] == forb_file and s["pattern_id"] == forb_pat
                    for s in builtin_sinks
                ):
                    issues.append(
                        f"false-positive builtin sink ({forb_file}, {forb_pat}) on guarded code"
                    )

            if case.is_vulnerable:
                if chain is None:
                    issues.append(
                        "no multi-hop chain traced"
                        + (" (auto entrypoint discovery)" if case.require_auto_entrypoint else "")
                    )
                else:
                    if chain.entrypoint_file != case.entrypoint["file_path"]:
                        issues.append(
                            f"unexpected entrypoint_file={chain.entrypoint_file!r} "
                            f"(expected {case.entrypoint['file_path']!r})"
                        )
                    if chain.hop_count < case.expected_min_hops:
                        issues.append(
                            f"hop_count={chain.hop_count} < expected {case.expected_min_hops}"
                        )
                    for ek in case.expected_edge_kinds:
                        if ek not in chain.edge_kinds:
                            issues.append(f"missing edge_kind={ek!r} (got {chain.edge_kinds})")
                if case.extra_check is not None:
                    ok, detail = case.extra_check(
                        graph,
                        {
                            "chains": chains,
                            "chain": chain,
                            "summaries": summaries,
                            "packet": packet,
                            "builtin_sinks": builtin_sinks,
                        },
                    )
                    if not ok:
                        issues.append(detail)
                if case.check_sink_taint and not taint.tainted_params_to_sink:
                    issues.append(
                        f"analyze_function_taint missed sink taint "
                        f"(sinks={taint.sinks_reached}, sanitizers={taint.sanitizers})"
                    )
                if issues:
                    fn += 1
                    lang_bucket["fn"] += 1
                else:
                    tp += 1
                    lang_bucket["tp"] += 1
            else:
                if chain is None:
                    issues.append("no multi-hop chain traced on guarded negative control")
                else:
                    if chain.hop_count < case.expected_min_hops:
                        issues.append(
                            f"hop_count={chain.hop_count} < expected {case.expected_min_hops}"
                        )
                    for ek in case.expected_edge_kinds:
                        if ek not in chain.edge_kinds:
                            issues.append(f"missing edge_kind={ek!r} (got {chain.edge_kinds})")
                    guard_kinds = {g["kind"] for g in chain.guards_along_chain}
                    for gk in case.expected_guard_kinds:
                        if gk not in guard_kinds:
                            issues.append(f"missing guard kind={gk!r} (got {sorted(guard_kinds)})")
                if packet is not None:
                    if packet.get("taint_connected"):
                        issues.append(
                            "guarded negative control falsely marked taint_connected=True"
                        )
                    if (
                        "auth_check" in case.expected_guard_kinds
                        and int(packet.get("auth_guard_count") or 0) < 1
                    ):
                        issues.append("guarded negative control missing auth_guard_count >= 1")
                if taint.tainted_params_to_sink:
                    issues.append(
                        f"guarded sink falsely marked tainted: {taint.tainted_params_to_sink}"
                    )
                for san in case.expected_sanitizers:
                    if san not in taint.sanitizers:
                        issues.append(f"missing sanitizer={san!r} (got {taint.sanitizers})")
                if issues:
                    fp += 1
                    lang_bucket["fp"] += 1
                else:
                    tn += 1
                    lang_bucket["tn"] += 1

            case_results.append(
                {
                    "case_id": case.case_id,
                    "family": case.family,
                    "is_vulnerable": case.is_vulnerable,
                    "passed": not issues,
                    "hop_count": chain.hop_count if chain is not None else 0,
                    "edge_kinds": list(chain.edge_kinds) if chain is not None else [],
                    "guards_count": len(chain.guards_along_chain) if chain is not None else 0,
                    "sanitizers": list(taint.sanitizers),
                    "taint_connected": bool(packet["taint_connected"]) if packet else False,
                    "issues": issues,
                }
            )

        elapsed = time.perf_counter() - t_start
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        guard_precision = tn / (tn + fp) if (tn + fp) else 0.0

        per_language: dict[str, dict[str, Any]] = {}
        for fam, counts in sorted(per_lang_counts.items()):
            f_tp, f_fn, f_tn, f_fp = counts["tp"], counts["fn"], counts["tn"], counts["fp"]
            per_language[fam] = {
                **counts,
                "recall": round(f_tp / (f_tp + f_fn), 4) if (f_tp + f_fn) else 0.0,
                "precision": round(f_tp / (f_tp + f_fp), 4) if (f_tp + f_fp) else 0.0,
                "guard_precision": round(f_tn / (f_tn + f_fp), 4) if (f_tn + f_fp) else 0.0,
            }

        return {
            "total_cases": len(cases),
            "vulnerable_cases": tp + fn,
            "negative_controls": tn + fp,
            "tp": tp,
            "fn": fn,
            "tn": tn,
            "fp": fp,
            "recall": round(recall, 4),
            "precision": round(precision, 4),
            "guard_precision": round(guard_precision, 4),
            "per_language": per_language,
            "runtime_seconds": round(elapsed, 4),
            "case_results": case_results,
        }
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def format_scorecard_markdown(metrics: dict[str, Any]) -> str:
    """Format deterministic Markdown scorecard suitable for Wave 4 recording."""
    lines = [
        "# ShadowLens v10 Enterprise Multi-Language Call-Chain Accuracy Scorecard",
        "",
        "## Summary Metrics",
        "",
        "| Metric | Measured Value | Target |",
        "| --- | --- | --- |",
        f"| Total Cases | {metrics['total_cases']} ({metrics['vulnerable_cases']} vulnerable / {metrics['negative_controls']} guarded) | >= 24 |",
        f"| True Positives (TP) / False Negatives (FN) | {metrics['tp']} / {metrics['fn']} | - |",
        f"| True Negatives (TN) / False Positives (FP) | {metrics['tn']} / {metrics['fp']} | - |",
        f"| Path Recall | {metrics['recall'] * 100:.1f}% | >= 90.0% |",
        f"| Precision | {metrics['precision'] * 100:.1f}% | >= 90.0% |",
        f"| Guard/Sanitizer Precision | {metrics['guard_precision'] * 100:.1f}% | >= 90.0% |",
        f"| Indexing + Tracing Runtime | {metrics['runtime_seconds']:.3f}s | < 8.0s |",
        "",
        "## Per-Language Breakdown",
        "",
        "| Language | Total | TP | FN | TN | FP | Recall | Precision | Guard Precision |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for lang, stats in sorted(metrics["per_language"].items()):
        lines.append(
            f"| {lang} | {stats['total']} | {stats['tp']} | {stats['fn']} | "
            f"{stats['tn']} | {stats['fp']} | {stats['recall'] * 100:.1f}% | "
            f"{stats['precision'] * 100:.1f}% | {stats['guard_precision'] * 100:.1f}% |"
        )

    lines.extend(
        [
            "",
            "## Case Matrix",
            "",
            "| Case ID | Language | Type | Status | Hops | Edge Kinds | Guards |",
            "| --- | --- | --- | --- | ---: | --- | ---: |",
        ]
    )
    for row in metrics["case_results"]:
        kind = "vulnerable" if row["is_vulnerable"] else "guarded"
        status = "PASS" if row["passed"] else f"FAIL ({'; '.join(row['issues'])})"
        edges = ", ".join(row["edge_kinds"]) if row["edge_kinds"] else "-"
        lines.append(
            f"| `{row['case_id']}` | {row['family']} | {kind} | {status} | "
            f"{row['hop_count']} | {edges} | {row['guards_count']} |"
        )

    compact_json = {
        k: metrics[k]
        for k in (
            "total_cases",
            "tp",
            "fn",
            "tn",
            "fp",
            "recall",
            "precision",
            "guard_precision",
            "per_language",
            "runtime_seconds",
        )
    }
    lines.extend(
        [
            "",
            "## Machine-Readable JSON",
            "",
            "```json",
            json.dumps(compact_json, indent=2, sort_keys=True),
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def test_v10_enterprise_25_case_multilang_benchmark(tmp_path: Path) -> None:
    cases = _build_v10_cases()
    assert len(cases) == 25
    assert sum(1 for c in cases if c.is_vulnerable) == 20
    assert sum(1 for c in cases if not c.is_vulnerable) == 5
    assert {c.family for c in cases} == {"go", "python", "typescript", "php", "java"}
    assert sum(1 for c in cases if c.family == "go") == 6
    assert sum(1 for c in cases if c.family == "python") == 5
    assert sum(1 for c in cases if c.family == "typescript") == 5
    assert sum(1 for c in cases if c.family == "php") == 5
    assert sum(1 for c in cases if c.family == "java") == 4

    metrics = run_v10_enterprise_benchmark(tmp_path)

    compact_json = {
        k: metrics[k]
        for k in (
            "total_cases",
            "tp",
            "fn",
            "tn",
            "fp",
            "recall",
            "precision",
            "guard_precision",
            "per_language",
            "runtime_seconds",
        )
    }
    print("\n[v10-bench] " + json.dumps(compact_json, sort_keys=True))

    failures = [r for r in metrics["case_results"] if not r["passed"]]
    if failures:
        print("[v10-bench] CASE_FAILURES:")
        for row in failures:
            print(f"  - {row['case_id']} ({row['family']}): {'; '.join(row['issues'])}")

    assert metrics["recall"] >= 0.90, (
        f"Path recall {metrics['recall']:.1%} < 90%; failures={failures}"
    )
    assert metrics["precision"] >= 0.90, (
        f"Precision {metrics['precision']:.1%} < 90%; failures={failures}"
    )
    assert metrics["guard_precision"] >= 0.90, (
        f"Guard/Sanitizer precision {metrics['guard_precision']:.1%} < 90%; failures={failures}"
    )
    assert metrics["runtime_seconds"] < 8.0, (
        f"Indexing + tracing took {metrics['runtime_seconds']:.3f}s >= 8.0s budget"
    )


def test_v10_scorecard_formatter_and_json_contract(tmp_path: Path) -> None:
    metrics = run_v10_enterprise_benchmark(tmp_path)
    required_keys = {
        "total_cases",
        "tp",
        "fn",
        "tn",
        "fp",
        "recall",
        "precision",
        "per_language",
        "runtime_seconds",
    }
    assert required_keys.issubset(metrics)
    md = format_scorecard_markdown(metrics)
    assert "ShadowLens v10 Enterprise Multi-Language Call-Chain Accuracy Scorecard" in md
    assert '"total_cases": 25' in md
    for lang in ("go", "python", "typescript", "php", "java"):
        assert f"| {lang} |" in md


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run ShadowLens v10 25-case enterprise multi-language call-chain benchmark."
    )
    parser.add_argument(
        "--write-scorecard",
        type=Path,
        default=None,
        help="Optional path to write Markdown (.md) or JSON (.json) scorecard.",
    )
    args = parser.parse_args(argv)

    metrics = run_v10_enterprise_benchmark()
    summary = {
        k: metrics[k]
        for k in (
            "total_cases",
            "tp",
            "fn",
            "tn",
            "fp",
            "recall",
            "precision",
            "guard_precision",
            "per_language",
            "runtime_seconds",
        )
    }
    if args.write_scorecard is not None:
        out_path: Path = args.write_scorecard
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if out_path.suffix.lower() == ".json":
            out_path.write_text(
                json.dumps(metrics, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
        else:
            out_path.write_text(format_scorecard_markdown(metrics), encoding="utf-8")

    print(json.dumps(summary, indent=2, sort_keys=True))
    return (
        0
        if (
            metrics["recall"] >= 0.90
            and metrics["precision"] >= 0.90
            and metrics["guard_precision"] >= 0.90
            and metrics["runtime_seconds"] < 8.0
        )
        else 1
    )


if __name__ == "__main__":
    raise SystemExit(main())
