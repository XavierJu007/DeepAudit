"""Tests for deterministic multi-language AST context extraction and FP-gate integration."""

from __future__ import annotations

from pathlib import Path

from app.services.audit_engine.ast_context import (
    enrich_cross_file_context,
    extract_file_ast_info,
    matching_defenses_for_vuln,
)
from app.services.audit_engine.grounding import (
    RepoSymbolIndex,
    build_cross_file_context,
    build_cross_file_context_in_memory,
    evaluate_balanced_fp_gate,
)


def _write(root: Path, rel: str, content: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class TestLanguageExtraction:
    def test_python_routes_depends_guards_and_sinks(self):
        src = "\n".join(
            [
                "from pathlib import Path",
                "import subprocess",
                "from fastapi import APIRouter, Depends",
                "from sqlalchemy import text",
                "router = APIRouter()",
                "ALLOWED_HOSTS = {'api.example.com'}",
                "",
                "@router.post('/users', dependencies=[Depends(require_admin)])",
                "def update_user(user_id: str, host: str, base: Path, p: str, db=Depends(get_db), t=Depends(verify_tenant)):",
                "    if not is_admin:",
                "        return None",
                "    uid = int(user_id)",
                "    target = (base / p).resolve()",
                "    if not target.is_relative_to(base):",
                "        raise ValueError('bad path')",
                "    if host not in ALLOWED_HOSTS:",
                "        raise ValueError('bad host')",
                "    db.execute(text('SELECT * FROM users WHERE id = :id'), {'id': uid})",
                "    subprocess.run(['ls', '-la'], shell=False)",
                "    db.execute(f'SELECT * FROM users WHERE name = {host}')",
                "    subprocess.run(['sh', '-c', p])",
                "",
                "@bp.route('/items')",
                "@login_required",
                "def list_items():",
                "    return 'ok'",
                "",
                "urlpatterns = [path('legacy/', list_items)]",
            ]
        )
        info = extract_file_ast_info("app/routes.py", src)
        assert info.language == "python"
        assert len(info.entrypoints) >= 3
        guard_symbols = {g.symbol for g in info.guards}
        assert {
            "require_admin",
            "verify_tenant",
            "login_required",
            "if_auth_check",
        } <= guard_symbols

        fn = next(f for f in info.functions if f.name == "update_user")
        sink_kinds = {s.kind for s in fn.sink_defenses}
        assert {
            "typed_coercion",
            "path_containment",
            "ssrf_allowlist",
            "parameterized_sql",
            "safe_subprocess_list",
            "constant_only_input",
        } <= sink_kinds
        unsafe_kinds = {u.kind for u in fn.unsafe_sinks}
        assert {"unsafe_sql_sink", "unsafe_subprocess"} <= unsafe_kinds

    def test_python_syntax_error_and_unknown_suffix_fallback(self):
        broken = extract_file_ast_info("app/broken.py", "def oops(:\n    pass")
        assert broken.language == "python"
        assert broken.functions == []
        unknown = extract_file_ast_info("README.md", "# hello")
        assert unknown.language == "unknown"
        assert unknown.entrypoints == []

    def test_typescript_routes_middleware_and_sinks(self):
        src = "\n".join(
            [
                "import express from 'express';",
                "import path from 'path';",
                "const router = express.Router();",
                "router.use(authMiddleware);",
                "router.post('/users', requireAuth, checkRole('admin'), async (req, res) => {",
                "  const uid = parseInt(req.params.id, 10);",
                "  await pool.query('SELECT * FROM users WHERE id = $1', [uid]);",
                "  db.prepare('SELECT * FROM items WHERE id = ?').get(uid);",
                "  execFile('ls', ['-la', req.query.dir]);",
                "  const full = path.resolve(BASE, req.query.file);",
                "  if (!full.startsWith(BASE)) throw new Error('escape');",
                "  if (!ALLOWED_HOSTS.includes(u.hostname)) return res.status(403);",
                "  await pool.query(`SELECT * FROM users WHERE name = ${req.query.name}`);",
                "  execFile('sh', ['-c', req.query.cmd]);",
                "});",
            ]
        )
        info = extract_file_ast_info("src/routes.ts", src)
        assert info.language == "typescript"
        assert info.entrypoints
        guard_syms = {g.symbol for g in [*info.guards, *info.middleware]}
        assert {"authMiddleware", "requireAuth", "checkRole"} <= guard_syms
        route_fn = next(f for f in info.functions if f.is_entrypoint)
        sink_kinds = {s.kind for s in route_fn.sink_defenses}
        assert {
            "parameterized_sql",
            "safe_subprocess_list",
            "path_containment",
            "ssrf_allowlist",
            "typed_coercion",
        } <= sink_kinds
        unsafe_kinds = {u.kind for u in route_fn.unsafe_sinks}
        assert {"unsafe_sql_sink", "unsafe_subprocess"} <= unsafe_kinds

    def test_nextjs_route_handler_detection(self):
        src = "export async function GET(req: Request) { return Response.json({}); }\n"
        info = extract_file_ast_info("app/api/health/route.ts", src)
        assert any(ep.symbol == "GET" for ep in info.entrypoints)

    def test_go_routes_middleware_and_sinks(self):
        src = "\n".join(
            [
                "package main",
                'import "net/http"',
                "func setup(r *gin.Engine) {",
                "    r.Use(AuthMiddleware())",
                '    r.GET("/users", func(c *gin.Context) { getUser(c) })',
                '    http.HandleFunc("/items", handleItems)',
                "}",
                "func getUser(id string) {",
                '    db.Query("SELECT * FROM users WHERE id = $1", id)',
                '    db.QueryContext(ctx, "SELECT * FROM users WHERE id = ?", id)',
                '    exec.Command("ls", "-la", id)',
                "    clean := filepath.Clean(id)",
                "    if !strings.HasPrefix(clean, base) { return }",
                "    if !allowedHosts[host] { return }",
                '    db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = %s", id))',
                '    exec.Command("sh", "-c", id)',
                "}",
            ]
        )
        info = extract_file_ast_info("cmd/server.go", src)
        assert info.language == "go"
        assert len(info.entrypoints) >= 2
        assert any(g.symbol == "AuthMiddleware" for g in info.middleware)
        assert any(f.name.startswith("<route:") and f.is_entrypoint for f in info.functions)
        fn = next(f for f in info.functions if f.name == "getUser")
        sink_kinds = {s.kind for s in fn.sink_defenses}
        assert {
            "parameterized_sql",
            "safe_subprocess_list",
            "path_containment",
            "ssrf_allowlist",
        } <= sink_kinds
        unsafe_kinds = {u.kind for u in fn.unsafe_sinks}
        assert {"unsafe_sql_sink", "unsafe_subprocess"} <= unsafe_kinds

    def test_java_spring_annotations_and_sinks(self):
        src = "\n".join(
            [
                "import org.springframework.web.bind.annotation.*;",
                "@RestController",
                '@RequestMapping("/api")',
                '@Secured("ROLE_USER")',
                "public class UserController {",
                '    @GetMapping("/users")',
                "    @PreAuthorize(\"hasRole('ADMIN')\")",
                "    public String getUser(String id) {",
                '        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");',
                '        ProcessBuilder pb = new ProcessBuilder(Arrays.asList("ls", id));',
                "        if (!target.normalize().startsWith(base)) { throw new SecurityException(); }",
                '        if (!ALLOWED_HOSTS.contains(uri.getHost())) { return ""; }',
                '        conn.prepareStatement("SELECT * FROM users WHERE id = " + id);',
                '        new ProcessBuilder("sh", "-c", id);',
                '        return "";',
                "    }",
                '    @Query("SELECT u FROM User u WHERE u.name = :name")',
                "    public Object findByName(String name) { return null; }",
                "}",
            ]
        )
        info = extract_file_ast_info("src/UserController.java", src)
        assert info.language == "java"
        assert any(ep.symbol == "getUser" for ep in info.entrypoints)
        guard_syms = {g.symbol for g in info.guards}
        assert {"Secured", "PreAuthorize"} <= guard_syms
        fn = next(f for f in info.functions if f.name == "getUser")
        sink_kinds = {s.kind for s in fn.sink_defenses}
        assert {
            "parameterized_sql",
            "safe_subprocess_list",
            "path_containment",
            "ssrf_allowlist",
        } <= sink_kinds
        unsafe_kinds = {u.kind for u in fn.unsafe_sinks}
        assert {"unsafe_sql_sink", "unsafe_subprocess"} <= unsafe_kinds
        repo_fn = next(f for f in info.functions if f.name == "findByName")
        assert any(s.kind == "parameterized_sql" for s in repo_fn.sink_defenses)


class TestCrossFileTracingAndFPGate:
    def test_three_hop_caller_tracing_and_cycle_safety(self, tmp_path: Path):
        files = {
            "app/routes.py": (
                "from fastapi import APIRouter, Depends\n"
                "from app.controller import handle_report\n"
                "router = APIRouter()\n"
                "\n"
                "@router.get('/report')\n"
                "def report_route(user_id: str, tenant=Depends(require_tenant)):\n"
                "    return handle_report(user_id)\n"
            ),
            "app/controller.py": (
                "from app.service import load_report\n"
                "def handle_report(user_id: str):\n"
                "    return load_report(user_id)\n"
            ),
            "app/service.py": (
                "from app.repo import query_report\n"
                "def load_report(user_id: str):\n"
                "    return query_report(user_id)\n"
            ),
            "app/repo.py": (
                "def query_report(user_id: str):\n"
                "    return cursor.execute(f'SELECT * FROM reports WHERE id = {user_id}')\n"
            ),
        }
        enrichment = enrich_cross_file_context(
            "app/repo.py",
            2,
            2,
            files,
            max_hops=3,
            max_chars=400,
        )
        assert enrichment.hops_traced == 3
        assert any(ep.file_path == "app/routes.py" for ep in enrichment.entrypoints)
        assert any(g.symbol == "require_tenant" for g in enrichment.guards)
        assert "upstream_auth_guard" in enrichment.sink_safety
        assert "parameterized_sql" not in enrichment.sink_safety
        assert len("\n".join(enrichment.summary_lines)) <= 400

        # Verify cycle safety: a -> b -> a terminates cleanly.
        cyclic = {
            "a.py": "from b import func_b\ndef func_a(x):\n    return func_b(x)\n",
            "b.py": "from a import func_a\ndef func_b(x):\n    return func_a(x)\n",
        }
        cyc_res = enrich_cross_file_context("a.py", 3, 3, cyclic, max_hops=3)
        assert cyc_res.hops_traced <= 3

        # Disk integration upgrades has_external_entrypoint_caller for 3-hop chain.
        for rel, content in files.items():
            _write(tmp_path, rel, content)
        index = RepoSymbolIndex(tmp_path).build()
        ctx = build_cross_file_context(
            tmp_path,
            "app/repo.py",
            files["app/repo.py"],
            index=index,
            line_start=2,
            line_end=2,
        )
        assert ctx.has_external_entrypoint_caller is True
        assert ctx.ast_summary_lines
        assert "AST cross-file summary:" in ctx.to_prompt_block()

    def test_auth_guard_does_not_suppress_real_sqli_but_mitigates_idor_and_auth_bypass(self):
        files = {
            "app/routes.py": (
                "from fastapi import APIRouter, Depends\n"
                "router = APIRouter()\n"
                "\n"
                "@router.get('/users')\n"
                "def get_user(user_id: str, tenant=Depends(require_tenant)):\n"
                "    safe = cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))\n"
                "    return cursor.execute(f'SELECT * FROM users WHERE name = {user_id}')\n"
            ),
        }
        index = RepoSymbolIndex.from_file_map(files)
        # Focus strictly on line 7 (vulnerable SQLi), NOT line 6 (safe parameterized query).
        ctx = build_cross_file_context_in_memory(
            "app/routes.py",
            files["app/routes.py"],
            index=index,
            line_start=7,
            line_end=7,
        )
        assert "upstream_auth_guard" in ctx.sink_safety
        assert "parameterized_sql" not in ctx.sink_safety

        sqli_decision = evaluate_balanced_fp_gate(
            file_path="app/routes.py",
            severity="high",
            reachability="external_proven",
            cross_file_ctx=ctx,
            vulnerability_type="sql_injection",
        )
        assert sqli_decision.verdict == "accepted"
        assert sqli_decision.severity == "high"
        assert any("require_tenant" in item for item in sqli_decision.counter_evidence)

        idor_decision = evaluate_balanced_fp_gate(
            file_path="app/routes.py",
            severity="high",
            reachability="external_proven",
            cross_file_ctx=ctx,
            vulnerability_type="idor",
        )
        assert idor_decision.verdict == "rejected_fp"
        assert any("require_tenant" in item for item in idor_decision.counter_evidence)

        # Generic login check must NOT auto-reject IDOR (only auth_bypass).
        login_files = {
            "app/routes.py": (
                "from fastapi import APIRouter, Depends\n"
                "router = APIRouter()\n"
                "\n"
                "@router.get('/users')\n"
                "def get_user(user_id: str, user=Depends(get_current_user)):\n"
                "    return fetch_user(user_id)\n"
            ),
        }
        login_ctx = build_cross_file_context_in_memory(
            "app/routes.py",
            login_files["app/routes.py"],
            index=RepoSymbolIndex.from_file_map(login_files),
            line_start=6,
            line_end=6,
        )
        assert (
            matching_defenses_for_vuln(
                "idor", login_ctx.ast_enrichment.guards, login_ctx.sink_safety
            )
            == []
        )
        assert matching_defenses_for_vuln(
            "auth_bypass", login_ctx.ast_enrichment.guards, login_ctx.sink_safety
        )

    def test_downward_helper_inspection_safe_vs_unsafe_sql_wrapper(self):
        files = {
            "app/routes.py": (
                "from app.db import find_user_safe, exec_sql_wrapper, find_user_unsafe\n"
                "\n"
                "def route_safe(user_id):\n"
                "    return find_user_safe(user_id)\n"
                "\n"
                "def route_wrapper_const(user_id):\n"
                "    return exec_sql_wrapper('SELECT * FROM users WHERE id = ?', (user_id,))\n"
                "\n"
                "def route_wrapper_dyn(user_id):\n"
                "    return exec_sql_wrapper(f'SELECT * FROM users WHERE id = {user_id}', ())\n"
                "\n"
                "def route_unsafe(user_id):\n"
                "    return find_user_unsafe(user_id)\n"
            ),
            "app/db.py": (
                "def find_user_safe(user_id):\n"
                "    return cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))\n"
                "\n"
                "def exec_sql_wrapper(sql, params):\n"
                "    return cursor.execute(sql, params)\n"
                "\n"
                "def find_user_unsafe(user_id):\n"
                "    return cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')\n"
            ),
        }
        index = RepoSymbolIndex.from_file_map(files)

        safe_ctx = build_cross_file_context_in_memory(
            "app/routes.py", files["app/routes.py"], index=index, line_start=4, line_end=4
        )
        assert "parameterized_sql" in safe_ctx.sink_safety
        safe_decision = evaluate_balanced_fp_gate(
            file_path="app/routes.py",
            severity="high",
            reachability="external_proven",
            cross_file_ctx=safe_ctx,
            vulnerability_type="sql_injection",
        )
        assert safe_decision.verdict == "rejected_fp"
        assert any("app/db.py:2" in ev for ev in safe_decision.counter_evidence)

        const_wrap_ctx = build_cross_file_context_in_memory(
            "app/routes.py", files["app/routes.py"], index=index, line_start=7, line_end=7
        )
        assert "parameterized_sql" in const_wrap_ctx.sink_safety

        dyn_wrap_ctx = build_cross_file_context_in_memory(
            "app/routes.py", files["app/routes.py"], index=index, line_start=10, line_end=10
        )
        assert "parameterized_sql" not in dyn_wrap_ctx.sink_safety
        dyn_decision = evaluate_balanced_fp_gate(
            file_path="app/routes.py",
            severity="high",
            reachability="external_proven",
            cross_file_ctx=dyn_wrap_ctx,
            vulnerability_type="sql_injection",
        )
        assert dyn_decision.verdict == "accepted"

        unsafe_ctx = build_cross_file_context_in_memory(
            "app/routes.py", files["app/routes.py"], index=index, line_start=13, line_end=13
        )
        assert "parameterized_sql" not in unsafe_ctx.sink_safety
        assert any("unsafe sink" in line for line in unsafe_ctx.ast_summary_lines)
