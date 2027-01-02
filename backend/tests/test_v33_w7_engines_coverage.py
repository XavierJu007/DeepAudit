"""ShadowLens v33.0 Wave 7 backend coverage tests for four audit-engine modules.

Covers:
1. ``app.services.audit_engine.benchmark_lab_pkg.model_comparison``
2. ``app.services.audit_engine.route_matrix_pkg.js_ts_extractor``
3. ``app.services.audit_engine.interproc.extractors.lang_calls``
4. ``app.services.audit_engine.call_chain_bridges.cross_service_pkg.mq_bridges``
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import HTTPException

from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    AgentTreeNode,
    AuditSlice,
    CriticVerdict,
    VerificationTier,
    VulnerabilitySeverity,
    VulnerabilityType,
)
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.services.audit_engine import call_chain_engine, interproc_taint
from app.services.audit_engine.benchmark_lab_pkg.model_comparison import (
    _extract_prompt_template_name,
    _extract_task_model,
    _task_duration_ms,
    build_model_prompt_comparison,
)
from app.services.audit_engine.call_chain_bridges import cross_service_bridges
from app.services.audit_engine.call_chain_bridges.cross_service_pkg.mq_bridges import (
    _apply_mq_bridges,
    _extract_file_consts,
)
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.route_matrix import extract_route_matrix
from app.services.audit_engine.route_matrix_pkg.js_ts_extractor import _extract_js_ts_routes


def _write_repo(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _build_interproc_report(tmp_path: Path, files: dict[str, str]) -> dict[str, Any]:
    _write_repo(tmp_path, files)
    idx = CodeIndex(tmp_path, db_path=tmp_path / ".code_index.db")
    idx.build()
    try:
        sg = call_chain_engine.CallSupergraph.from_code_index(idx)
    finally:
        idx.close()
    return interproc_taint.build_interprocedural_taint_report(tmp_path, sg)


# =====================================================================
# 1. model_comparison.py
# =====================================================================


def test_model_comparison_helper_extractors_and_duration() -> None:
    t_prov = SimpleNamespace(
        provenance={"model": "  claude-sonnet-4  ", "prompt_template_name": "Sec-V1"},
        llm_config={"model": "ignored"},
        audit_plan={"model": "ignored2", "active_duration_ms": 1234.6},
        agent_config={"prompt_template_name": "ignored"},
        started_at=None,
        completed_at=None,
    )
    assert _extract_task_model(t_prov) == "claude-sonnet-4"
    assert _extract_prompt_template_name(t_prov) == "Sec-V1"
    assert _task_duration_ms(t_prov, 9999) == 1235

    t_llm_model = SimpleNamespace(
        provenance="not-a-dict",
        llm_config={"model": "gpt-4.1"},
        audit_plan={"prompt_template_name": "Audit-Plan-Prompt", "active_duration_ms": True},
        agent_config=None,
        started_at=None,
        completed_at=None,
    )
    assert _extract_task_model(t_llm_model) == "gpt-4.1"
    assert _extract_prompt_template_name(t_llm_model) == "Audit-Plan-Prompt"
    assert _task_duration_ms(t_llm_model, 4500) == 4500

    t_llm_camel = SimpleNamespace(
        provenance=None,
        llm_config={"model": "   ", "llmModel": "qwen2.5-coder"},
        audit_plan={"active_duration_ms": -10},
        agent_config={"prompt_template_name": "AgentCfg-Prompt"},
        started_at=datetime(2026, 1, 1, 0, 0, 0),
        completed_at=datetime(2026, 1, 1, 0, 0, 3, 250000),
    )
    assert _extract_task_model(t_llm_camel) == "qwen2.5-coder"
    assert _extract_prompt_template_name(t_llm_camel) == "AgentCfg-Prompt"
    assert _task_duration_ms(t_llm_camel, 0) == 3250

    t_plan_model = SimpleNamespace(
        provenance={},
        llm_config={},
        audit_plan={"model": "gemini-2.5-pro"},
        agent_config={},
        started_at=datetime(2026, 1, 1, 0, 0, 5, tzinfo=UTC),
        completed_at=datetime(2026, 1, 1, 0, 0, 2, tzinfo=UTC),
    )
    assert _extract_task_model(t_plan_model) == "gemini-2.5-pro"
    assert _task_duration_ms(t_plan_model, None) == 0

    t_empty = SimpleNamespace(
        provenance={"model": "\x00  ", "prompt_template_name": ""},
        llm_config=None,
        audit_plan={},
        agent_config={"prompt_template_name": "   "},
        started_at=None,
        completed_at=None,
    )
    assert _extract_task_model(t_empty) == "unknown"
    assert _extract_prompt_template_name(t_empty) == "default"
    assert _task_duration_ms(t_empty, None) == 0


async def test_model_comparison_empty_and_rbac_errors(rbac_sessions) -> None:
    async with rbac_sessions() as db:
        viewer = await db.get(User, "viewer")
        outsider = await db.get(User, "outsider")
        assert viewer is not None and outsider is not None

        db.add(Project(id="proj-empty", name="Empty", owner_id="owner", source_type="zip"))
        db.add(
            ProjectMember(id="pm-v-empty", project_id="proj-empty", user_id="viewer", role="viewer")
        )
        await db.commit()

        res_global = await build_model_prompt_comparison(db, viewer, project_id="   ")
        assert res_global == {"groups": [], "total_tasks_analyzed": 0}

        res_empty_proj = await build_model_prompt_comparison(db, viewer, project_id="proj-empty")
        assert res_empty_proj == {"groups": [], "total_tasks_analyzed": 0}

        with pytest.raises(HTTPException) as exc_403:
            await build_model_prompt_comparison(db, outsider, project_id="proj-empty")
        assert exc_403.value.status_code == 403

        with pytest.raises(HTTPException) as exc_404:
            await build_model_prompt_comparison(db, viewer, project_id="proj-missing")
        assert exc_404.value.status_code == 404


async def test_model_comparison_metrics_fallbacks_and_tie_breaking(rbac_sessions) -> None:
    now = datetime.now(UTC)
    async with rbac_sessions() as db:
        owner = await db.get(User, "owner")
        assert owner is not None

        db.add(Project(id="proj-cmp", name="Compare", owner_id="owner", source_type="zip"))

        # Group 1: 2 runs, model="z-model" (leads by runs_count=2)
        t1 = AgentTask(
            id="cmp-t1",
            project_id="proj-cmp",
            name="Run 1",
            status=AgentTaskStatus.COMPLETED,
            engine_mode="standard",
            audit_profile="deep",
            tokens_used=0,
            tokens_prompt=300,
            tokens_completion=200,
            findings_count=5,
            findings_rejected_fp=1,
            provenance={"model": "z-model", "prompt_template_name": "P1"},
            audit_plan={},
            repo_stats={"slices_skipped_memory": True},  # bool ignored -> uses AuditSlice count
            started_at=now - timedelta(seconds=10),
            completed_at=now - timedelta(seconds=4),
            created_at=now - timedelta(minutes=10),
            created_by="owner",
        )
        t2 = AgentTask(
            id="cmp-t2",
            project_id="proj-cmp",
            name="Run 2",
            status=AgentTaskStatus.FAILED,
            engine_mode="standard",
            audit_profile="deep",
            tokens_used=1000,
            findings_count=1,
            findings_rejected_fp=3,  # tests fallback active_findings clamp to 0 when no rows
            provenance={"model": "z-model", "prompt_template_name": "P1"},
            audit_plan={},
            repo_stats={"slices_skipped_memory": 4},
            created_at=now - timedelta(minutes=9),
            created_by="owner",
        )

        # Group 2: 1 run, 2 active findings (comes before 1-finding groups)
        t3 = AgentTask(
            id="cmp-t3",
            project_id="proj-cmp",
            name="Run 3",
            status=AgentTaskStatus.COMPLETED,
            engine_mode="standard",
            audit_profile="standard",
            tokens_used=400,
            findings_count=2,
            findings_rejected_fp=0,
            provenance={"model": "m-model", "prompt_template_name": "P2"},
            created_at=now - timedelta(minutes=8),
            created_by="owner",
        )

        # Tie-breaking groups (all runs_count=1, active_findings=1)
        tie_specs = [
            ("cmp-tie-4", "b-model", "T2", "standard", "standard", 7),
            ("cmp-tie-3", "a-model", "T2", "standard", "standard", 6),
            ("cmp-tie-2", "a-model", "T1", "quick", "standard", 5),
            ("cmp-tie-1", "a-model", "T1", "quick", "deep_joern", 4),
        ]
        tie_tasks = [
            AgentTask(
                id=tid,
                project_id="proj-cmp",
                name=tid,
                status=AgentTaskStatus.COMPLETED,
                engine_mode=eng,
                audit_profile=prof,
                tokens_used=100,
                findings_count=1,
                findings_rejected_fp=0,
                provenance={"model": mdl, "prompt_template_name": pt},
                created_at=now - timedelta(minutes=mins),
                created_by="owner",
            )
            for tid, mdl, pt, prof, eng, mins in tie_specs
        ]
        db.add_all([t1, t2, t3, *tie_tasks])

        # Findings only on t1 (t2/t3/ties exercise fallback counters)
        db.add_all(
            [
                AgentFinding(
                    id="cmp-f1",
                    task_id="cmp-t1",
                    vulnerability_type=VulnerabilityType.SQL_INJECTION,
                    severity=VulnerabilitySeverity.HIGH,
                    title="SQLi A",
                    critic_verdict=CriticVerdict.ACCEPTED,
                    verification_tier=VerificationTier.TIER_A_POC,
                ),
                AgentFinding(
                    id="cmp-f2",
                    task_id="cmp-t1",
                    vulnerability_type=VulnerabilityType.XSS,
                    severity=VulnerabilitySeverity.MEDIUM,
                    title="XSS Static",
                    critic_verdict=CriticVerdict.DOWNGRADED,
                    verification_tier=VerificationTier.TIER_C_STATIC,
                ),
                AgentFinding(
                    id="cmp-f3",
                    task_id="cmp-t1",
                    vulnerability_type=VulnerabilityType.SSRF,
                    severity=VulnerabilitySeverity.LOW,
                    title="FP SSRF",
                    critic_verdict="Rejected_FP",
                    verification_tier=VerificationTier.UNVERIFIED,
                ),
            ]
        )
        # Orchestrator tree node duration on t2 (t1 uses started/completed fallback -> 6000ms)
        db.add(
            AgentTreeNode(
                id="cmp-node-t2",
                task_id="cmp-t2",
                agent_id="orchestrator",
                agent_name="Orchestrator",
                agent_type="orchestrator",
                duration_ms=2000,
            )
        )
        # AuditSlice rows on t1: 1 via status, 1 via assigned_agent_id, 1 regular (ignored)
        db.add_all(
            [
                AuditSlice(
                    id="cmp-sl-1",
                    task_id="cmp-t1",
                    slice_key="s1",
                    slice_type="file",
                    title="S1",
                    status="SKIPPED_MEMORY",
                ),
                AuditSlice(
                    id="cmp-sl-2",
                    task_id="cmp-t1",
                    slice_key="s2",
                    slice_type="file",
                    title="S2",
                    status="completed",
                    assigned_agent_id="Project-Security-Memory",
                ),
                AuditSlice(
                    id="cmp-sl-3",
                    task_id="cmp-t1",
                    slice_key="s3",
                    slice_type="file",
                    title="S3",
                    status="completed",
                    assigned_agent_id="hunter-1",
                ),
            ]
        )
        await db.commit()

        result = await build_model_prompt_comparison(db, owner, project_id="proj-cmp", limit=9999)
        assert result["total_tasks_analyzed"] == 7
        groups = result["groups"]
        assert len(groups) == 6

        g0 = groups[0]
        assert g0["model"] == "z-model"
        assert g0["runs_count"] == 2
        assert g0["completed_count"] == 1
        assert g0["active_findings"] == 2  # 2 from t1 + max(0, 1 - 3) from t2
        assert g0["rejected_fp_count"] == 4  # 1 from t1 + 3 from t2
        assert g0["fp_reject_rate"] == round(4 / 6, 4)
        assert g0["dynamic_verified_count"] == 1
        assert g0["dynamic_proof_rate"] == 0.5
        assert g0["total_tokens"] == 1500  # (300 + 200) + 1000
        assert g0["tokens_per_finding"] == 750.0
        assert g0["avg_duration_ms"] == 4000  # avg(6000, 2000)
        assert g0["memory_skipped_slices"] == 6  # 2 from slices on t1 + 4 from repo_stats on t2

        # Second group has runs_count=1, active_findings=2
        assert groups[1]["model"] == "m-model"
        assert groups[1]["avg_duration_ms"] == 0
        assert groups[1]["fp_reject_rate"] == 0.0

        # Tie-break order for remaining 4 groups with runs_count=1, active_findings=1
        tie_order = [
            (g["model"], g["prompt_template_name"], g["audit_profile"], g["engine_mode"])
            for g in groups[2:]
        ]
        assert tie_order == [
            ("a-model", "T1", "quick", "deep_joern"),
            ("a-model", "T1", "quick", "standard"),
            ("a-model", "T2", "standard", "standard"),
            ("b-model", "T2", "standard", "standard"),
        ]

        # Limit clamping: negative limit clamps to 1
        limited = await build_model_prompt_comparison(db, owner, project_id="proj-cmp", limit=-5)
        assert limited["total_tasks_analyzed"] == 1


# =====================================================================
# 2. js_ts_extractor.py
# =====================================================================


def test_js_ts_extractor_express_and_fastify_routes() -> None:
    express_code = """
const express = require("express");
const router = express.Router();
const app = express();

app.use("/api", authMiddleware);
router.use("/admin", requireAdmin, auditLogger);

app.get("/api/users", zodValidator, async (req, res) => {
  if (!req.user) return res.status(401).end();
  if (req.user.isAdmin) {
    res.json({ ok: true });
  }
});

// @public
app.get("/api/public-info", (req, res) => res.json({ ok: 1 }));

app.post("/api/items", [requireAuth, public_endpoint], { ...extraOpts, preHandler: checkAuth, schema: {} }, createItem);
app.get("/api/composed", compose(requireAuth, requireAdmin), { preHandler: (req, res, next) => next() }, composedHandler);
app.get("/api/dup", h1); app.get("/api/dup", h2);

app.delete(`/api/items/${itemId}`, requireAdmin, (req, res) => {
  schema.parse(req.body);
  res.send("ok");
});

app.all("/api/any", makeAnyHandler());

router.route("/admin/orders").get(listOrders).post(chainedIgnored);
(router.route("/admin/paren")).get(parenIgnored);
router.route("/admin/orders").post(requireRole("admin"), createOrder);

router.route(dynamicRoutePath).get(dynHandler);
router.route().get(ignoredEmpty);

// Negative controls: must NOT be extracted as HTTP routes
cache.get("session:1", callback);
axios.get("/external/ping", { timeout: 1000 });
app.get("only_one_arg");
app.get(dynamicIdent, onlyTwoArgs);
"""
    exp_routes = _extract_js_ts_routes("src/express_app.js", express_code, "javascript")
    by_sig = {(r.method, r.path): r for r in exp_routes}

    assert ("GET", "/api/users") in by_sig
    r_users = by_sig[("GET", "/api/users")]
    assert r_users.framework == "express"
    assert "authMiddleware" in r_users.inherited_guards
    assert "if_no_req_user" in r_users.direct_guards
    assert "if_role_check" in r_users.direct_guards

    r_pub = by_sig[("GET", "/api/public-info")]
    assert "comment:public" in r_pub.public_markers

    r_items_post = by_sig[("POST", "/api/items")]
    assert r_items_post.framework == "fastify"  # object with schema triggers fastify flag
    assert r_items_post.has_input_validation is True
    assert "requireAuth" in r_items_post.direct_guards
    assert "checkAuth" in r_items_post.direct_guards
    assert "public_endpoint" in r_items_post.public_markers

    r_del = by_sig[("DELETE", "<dynamic>")]
    assert r_del.is_dynamic is True
    assert r_del.has_input_validation is True
    assert "requireAdmin" in r_del.direct_guards

    assert by_sig[("ANY", "/api/any")].handler == "makeAnyHandler"
    assert "requireAdmin" in by_sig[("GET", "/admin/orders")].inherited_guards
    assert "requireRole" in by_sig[("POST", "/admin/orders")].direct_guards
    assert any(r.is_dynamic and r.method == "GET" for r in exp_routes)
    assert not any("session:1" in r.path or "external" in r.path for r in exp_routes)

    fastify_code = """
import Fastify from "fastify";
const fastify = Fastify();

fastify.addHook("onRequest", verifyToken);
fastify.addHook("preHandler", requirePermission("items:write"));
fastify.addHook("onSend", responseLogger);

// @public
fastify.route({
  ...baseOpts,
  method: "POST",
  url: "/v1/items",
  preHandler: [requireRole("editor")],
  schema: { body: { type: "object" } },
  handler: createFastifyItem,
});

fastify.route({
  path: "/v1/open",
  preValidation: public_route,
  handler: async (req, reply) => {
    if (!req.session) return reply.code(401);
  },
});

fastify.route({
  method: "GET",
  url: dynamicUrlExpr,
  handler: dynHandler,
});

fastify.get("/v1/short", { onRequest: authMiddleware, schema: {} }, shortHandler);
"""
    fast_routes = _extract_js_ts_routes("src/fastify_app.ts", fastify_code, "typescript")
    fast_map = {(r.method, r.path): r for r in fast_routes}

    r_f_post = fast_map[("POST", "/v1/items")]
    assert r_f_post.framework == "fastify"
    assert r_f_post.handler == "createFastifyItem"
    assert r_f_post.has_input_validation is True
    assert "comment:public" in r_f_post.public_markers
    assert "verifyToken" in r_f_post.inherited_guards
    assert "requireRole" in r_f_post.direct_guards

    r_f_open = fast_map[("ANY", "/v1/open")]
    assert "public_route" in r_f_open.public_markers
    assert "if_no_req_user" in r_f_open.direct_guards

    assert fast_map[("GET", "<dynamic>")].is_dynamic is True
    assert fast_map[("GET", "/v1/short")].has_input_validation is True
    assert "requireAuth" in by_sig[("GET", "/api/composed")].direct_guards
    assert _extract_js_ts_routes("src/ignored.unknown", "code", "unknown_lang") == []


def test_js_ts_extractor_nextjs_and_nestjs_and_matrix_e2e(tmp_path: Path) -> None:
    next_app_code = """
import { z } from "zod";

export async function GET(req: Request) {
  if (!req.user) return new Response("unauth", { status: 401 });
  return Response.json({ ok: true });
}

// @public
export async function HEAD(req: Request) {
  return new Response(null, { status: 200 });
}

export const POST = withAuth(async (req: Request) => {
  z.object({ id: z.string() }).parse(await req.json());
  return Response.json({ created: true });
});

export const DELETE = public_endpoint(async (req: Request) => {
  return Response.json({ deleted: true });
});

export const PATCH = async (req: Request) => {
  if (req.user.role === "admin") return Response.json({ ok: true });
  return Response.json({ ok: false });
};

const localHelper = 1;
export { localHelper };
"""
    app_routes = _extract_js_ts_routes(
        "src/app/(dashboard)/users/[id]/route.ts", next_app_code, "typescript"
    )
    app_by_m = {r.method: r for r in app_routes}
    assert set(app_by_m) == {"GET", "HEAD", "POST", "DELETE", "PATCH"}
    assert all(r.path == "/users/[id]" and r.framework == "nextjs" for r in app_routes)
    assert "if_no_req_user" in app_by_m["GET"].direct_guards
    assert "comment:public" in app_by_m["HEAD"].public_markers
    assert "withAuth" in app_by_m["POST"].direct_guards
    assert app_by_m["POST"].has_input_validation is True
    assert "public_endpoint" in app_by_m["DELETE"].public_markers
    assert "if_role_check" in app_by_m["PATCH"].direct_guards

    next_root_routes = _extract_js_ts_routes(
        "app/route.ts", "export async function GET() { return null; }", "typescript"
    )
    assert len(next_root_routes) == 1 and next_root_routes[0].path == "/"

    next_pages_code = """
// @public
export default function handler(req, res) {
  joi.validate(req.body);
  res.status(200).json({ ok: true });
}
"""
    pages_routes = _extract_js_ts_routes("pages/api/(v1)/orders/index.js", next_pages_code, "javascript")
    assert len(pages_routes) == 1
    assert pages_routes[0].method == "ANY"
    assert pages_routes[0].path == "/api/orders"
    assert "comment:public" in pages_routes[0].public_markers
    assert pages_routes[0].has_input_validation is True

    nest_code = """
@Controller("admin")
@UseGuards(JwtAuthGuard)
@Roles("superadmin")
export class AdminController {
  private readonly service = true;

  @Get()
  listAll() {
    return [];
  }

  @Post("users")
  @Permissions("users:write")
  createUser(@Body() dto: any) {
    return dto;
  }

  // @public
  @Get("health")
  @Public()
  healthCheck() {
    return "ok";
  }

  @Patch(dynamicSubpath)
  @UseGuards()
  patchDynamic(@Param("id", ParseIntPipe) id: number) {
    return id;
  }

  @All("wildcard")
  handleAny() {
    return true;
  }

  helperNotARoute() {
    return 42;
  }
}

@Controller()
@RolesGuard
class RootController {
  @Delete("items/:id")
  @AllowAny
  removeItem() {}
}

@Controller("open")
@Public
export class OpenBareController {
  @Get("status")
  status() {}
}

class PlainHelperClass {
  @Get("ignored")
  notController() {}
}

@Controller("ambient")
declare class AmbientController {}
"""
    nest_routes = _extract_js_ts_routes("src/admin.controller.ts", nest_code, "typescript")
    nest_map = {(r.method, r.path): r for r in nest_routes}

    assert ("GET", "/admin") in nest_map
    assert nest_map[("GET", "/admin")].inherited_guards == [
        "UseGuards(JwtAuthGuard)",
        'Roles("superadmin")',
    ]
    r_create = nest_map[("POST", "/admin/users")]
    assert r_create.has_input_validation is True
    assert 'Permissions("users:write")' in r_create.direct_guards

    r_health = nest_map[("GET", "/admin/health")]
    assert "@Public" in r_health.public_markers
    assert "comment:public" in r_health.public_markers

    r_patch = nest_map[("PATCH", "<dynamic>")]
    assert r_patch.is_dynamic is True
    assert r_patch.has_input_validation is True
    assert "UseGuards" in r_patch.direct_guards

    assert ("ANY", "/admin/wildcard") in nest_map
    assert ("DELETE", "/items/:id") in nest_map
    assert ("GET", "/ignored") not in nest_map

    # Full extract_route_matrix integration across .tsx/.ts/.mjs/.cjs
    _write_repo(
        tmp_path,
        {
            "app/api/ping/route.tsx": "export async function GET() { return null; }\n",
            "src/server.mjs": 'app.post("/mjs/orders", requireAuth, (req, res) => {});\n',
            "src/ctrl.ts": nest_code,
        },
    )
    matrix = extract_route_matrix(tmp_path)
    assert set(matrix["frameworks"]) >= {"nextjs", "express", "nestjs"}
    assert matrix["summary"]["total_routes"] >= 7


# =====================================================================
# 3. interproc/extractors/lang_calls.py
# =====================================================================


def test_lang_calls_js_ts_go_and_java_extraction(tmp_path: Path) -> None:
    report = _build_interproc_report(
        tmp_path,
        {
            "web.ts": """
import { spawn, execFile } from "child_process";

function runJsHandlers(db: any, cmd: string, bin: string, uid: string) {
  spawn("sh", ["-c", cmd]);
  execFile("git", [cmd], { shell: true });
  spawn(bin, ["--flag"]);
  execFile("git", [cmd], { shell: false });
  execFile("git", ["status"], { shell: false });

  const stmt = db.prepare("SELECT * FROM users WHERE id = ?");
  stmt.execute("params", uid);
  stmt.execute("const_only");
  db.prepare("SELECT * FROM items WHERE id = ?").execute(uid);
  db.query("SELECT * FROM users WHERE id = ?", [uid]);
  db.query("SELECT * FROM users WHERE id = ?", "const_id");
  db.query("SELECT * FROM users WHERE id = " + uid);
}
""",
            "svc.go": """package main

import (
	"context"
	"database/sql"
	"os/exec"
)

func runGoHandlers(ctx context.Context, db *sql.DB, cmd string, bin string, uid string) {
	exec.Command("sh", "-c", cmd)
	exec.CommandContext(ctx, "bash", "-c", cmd)
	exec.Command(bin, "--help")
	exec.Command("ls", cmd)
	exec.Command("ls", "-la")

	db.QueryContext(ctx, "SELECT * FROM users WHERE id = $1", uid)
	db.ExecContext(ctx, "SELECT * FROM users WHERE name = " + uid)
}
""",
            "App.java": """
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Statement;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.springframework.expression.spel.support.SimpleEvaluationContext;

public class App {
    public void handleJava(Connection conn, String expr, String yamlBody, String uid) throws Exception {
        SimpleEvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();
        parser.parseExpression(expr).getValue(ctx);
        parser.parseExpression(expr).getValue(SimpleEvaluationContext.forReadOnlyDataBinding().build());

        Yaml safeYaml = new Yaml(new SafeConstructor());
        safeYaml.load(yamlBody);
        ObjectInputFilter filter = ObjectInputFilter.Config.createFilter("com.acme.*");

        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
        ps.setString(1, uid);
        ps.setInt(1, 42);
        ps.executeQuery();
        conn.prepareStatement("SELECT * FROM items WHERE id = ?").executeQuery(uid);

        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM users WHERE name = " + uid);
    }
}
""",
        },
    )

    unsan_kinds = {(c["file_path"], c["sink_kind"]) for c in report["chains"]}
    san_kinds = {(c["file_path"], c["sink_kind"]) for c in report["sanitized_paths"]}

    assert ("web.ts", "cmd_exec") in unsan_kinds
    assert ("web.ts", "sql_exec") in unsan_kinds
    assert ("web.ts", "cmd_exec") in san_kinds  # execFile(..., { shell: false }) -> constant_argv
    assert ("web.ts", "sql_exec") in san_kinds  # prepared/placeholder parameterized_sql

    assert ("svc.go", "cmd_exec") in unsan_kinds
    assert ("svc.go", "sql_exec") in unsan_kinds
    assert ("svc.go", "cmd_exec") in san_kinds
    assert ("svc.go", "sql_exec") in san_kinds

    assert ("App.java", "sql_exec") in unsan_kinds
    assert ("App.java", "sql_exec") in san_kinds
    # SafeConstructor / SimpleEvaluationContext guarded the deser & ssti sinks
    assert ("App.java", "deser") not in unsan_kinds
    assert ("App.java", "ssti") not in unsan_kinds


def test_lang_calls_php_python_rust_and_c_cpp_extraction(tmp_path: Path) -> None:
    report = _build_interproc_report(
        tmp_path,
        {
            "handler.php": """<?php
function handle_php($pdo, $conn, $request, $q, $url, $payload, $uid) {
    $a = $request->input('a');
    $b = $request->query('b');
    $c = input('c');
    system($a);
    system($b);
    system($c);

    $stmt = $pdo->prepare("SELECT * FROM users WHERE id = :id");
    $stmt->bindParam(':id', $uid);
    $stmt->execute();

    $mstmt = mysqli_prepare($conn, "SELECT * FROM users WHERE id = ?");
    mysqli_stmt_bind_param($mstmt, "s", $uid);
    $mstmt->execute();

    $bad = $pdo->prepare("SELECT * FROM users WHERE name = " . $uid);
    $bad->execute();

    mysqli_query($conn, "SELECT * FROM logs WHERE msg = " . $uid);
    mysqli_query($conn, "SELECT * FROM logs WHERE id = :id", $uid);

    $ch = curl_init();
    curl_setopt($ch, CURLOPT_URL, $url);
    curl_exec($ch);

    unserialize($payload, ["allowed_classes" => false]);
    unserialize('O:1:"A":0:{}', ["allowed_classes" => false]);
    unserialize($payload);

    DB::select("SELECT * FROM users WHERE name = " . $uid);
    DB::select("SELECT * FROM users WHERE id = :id", [$uid]);
    $q->whereRaw("name = " . $uid);
}
""",
            "runner.py": """
import subprocess
import yaml

def run_py(cmd, data):
    subprocess.run(cmd, shell=True)
    subprocess.run(cmd, shell=False)
    subprocess.run(["echo", "ok"], shell=False)
    subprocess.run(["echo", "ok"])
    yaml.load(data, Loader=yaml.SafeLoader)
    yaml.load("k: 1", Loader=yaml.SafeLoader)
""",
            "service.rs": """
fn handle_rs(pool: &Pool, cmd: String, bin: String, uid: String, raw_id: String) {
    let q = format!("SELECT * FROM users WHERE name = {uid}");
    let q2 = format!("SELECT {}", uid);
    sqlx::query(&q);
    sqlx::query(&q2);
    sqlx::query("SELECT * FROM users WHERE id = $1").bind(&uid).fetch_all(pool);
    sqlx::query("SELECT 1").bind("const").fetch_one(pool);
    diesel::sql_query("SELECT * FROM t WHERE id = $1").bind(&uid);

    let parsed = raw_id.parse::<i32>().unwrap();
    let _ = parsed;

    Command::new("sh").arg("-c").arg(&cmd);
    Command::new(bin).arg("--flag");
    Command::new("ls").arg(&cmd);
    Command::new("ls").arg("-la");

    let mut builder = Command::new("sh");
    builder.args(["-c", &cmd]);
}
""",
            "native.c": """
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void helper_c(const char *s) {
    (void)s;
}

void handle_c(const char *src, const char *user_fmt, const char *cmd) {
    char buf[64];
    char clean[64];
    char out[64];
    helper_c(src);
    strncpy(clean, src, sizeof(clean) - 1);
    strcpy(out, clean);

    snprintf(buf, sizeof(buf), user_fmt);
    printf(user_fmt);
    strcpy(buf, src);
    system(cmd);
}
""",
        },
    )

    unsan_kinds = {(c["file_path"], c["sink_kind"]) for c in report["chains"]}
    san_kinds = {(c["file_path"], c["sink_kind"]) for c in report["sanitized_paths"]}

    # PHP checks
    assert ("handler.php", "cmd_exec") in unsan_kinds
    assert ("handler.php", "sql_exec") in unsan_kinds
    assert ("handler.php", "sql_exec") in san_kinds
    assert ("handler.php", "ssrf") in unsan_kinds
    assert ("handler.php", "deser") in unsan_kinds
    assert ("handler.php", "deser") in san_kinds

    # Python checks
    assert ("runner.py", "cmd_exec") in unsan_kinds
    assert ("runner.py", "cmd_exec") in san_kinds
    assert ("runner.py", "deser") in san_kinds
    assert ("runner.py", "deser") not in unsan_kinds

    # Rust checks
    assert ("service.rs", "sql_exec") in unsan_kinds
    assert ("service.rs", "sql_exec") in san_kinds
    assert ("service.rs", "cmd_exec") in unsan_kinds
    assert ("service.rs", "cmd_exec") in san_kinds

    # C checks
    assert ("native.c", "unsafe_mem") in unsan_kinds
    assert ("native.c", "cmd_exec") in unsan_kinds
    assert ("native.c", "unsafe_mem") in san_kinds  # strncpy-sanitized flow to strcpy(out, clean)


# =====================================================================
# 4. mq_bridges.py
# =====================================================================


def test_mq_bridges_extract_file_consts_by_language() -> None:
    assert _extract_file_consts("java", 'private static final String TOPIC = "orders.v1";') == {
        "TOPIC": "orders.v1"
    }
    assert _extract_file_consts("kotlin", 'const val KT_Q = "kt.queue"') == {"KT_Q": "kt.queue"}
    assert _extract_file_consts("python", 'PY_TOPIC: str = "py.events"\nRAW_Q = \'py.raw\'') == {
        "PY_TOPIC": "py.events",
        "RAW_Q": "py.raw",
    }
    assert _extract_file_consts("go", 'const GoTopic = "go.events"\nGoQueue string = `go.q`') == {
        "GoTopic": "go.events",
        "GoQueue": "go.q",
    }
    assert _extract_file_consts(
        "typescript", 'export const JS_TOPIC = "js.events";\nlet q = `js.q`;'
    ) == {"JS_TOPIC": "js.events", "q": "js.q"}
    assert _extract_file_consts("php", '$TOPIC = "ignored";') == {}


def test_mq_bridges_multilang_kafka_rabbitmq_and_negative_controls(tmp_path: Path) -> None:
    repo = tmp_path / "mq_repo"
    _write_repo(
        repo,
        {
            # --- Java Kafka + RabbitMQ (constants, ProducerRecord, basicPublish, key=) ---
            "java-svc/Producer.java": (
                "package com.acme;\n"
                "import org.springframework.kafka.core.KafkaTemplate;\n"
                "import org.springframework.amqp.rabbit.core.RabbitTemplate;\n"
                "import org.apache.kafka.clients.producer.ProducerRecord;\n"
                "public class Producer {\n"
                '    private static final String K_TOPIC = "orders.created";\n'
                '    private static final String R_KEY = "rk.invoice";\n'
                "    private KafkaTemplate<String, String> broker;\n"
                "    private RabbitTemplate amqp;\n"
                "    public void pubKafkaConst(String msg) {\n"
                "        broker.send(K_TOPIC, msg);\n"
                "    }\n"
                "    public void pubKafkaDirect(String msg, Object emailClient) {\n"
                '        new ProducerRecord<String, String>("orders.direct", msg);\n'
                '        emailClient.send("orders.created", msg);\n'
                "    }\n"
                "    public void pubRabbitConvert(String msg) {\n"
                '        amqp.convertAndSend("ex.main", R_KEY, msg);\n'
                "    }\n"
                "    public void pubRabbitDirect(String msg) {\n"
                '        amqp.send("q.direct", msg);\n'
                "    }\n"
                "    public void pubRabbitRaw(String msg, Object channel) {\n"
                '        channel.basicPublish("", "rk.raw", null, msg.getBytes());\n'
                "    }\n"
                "}\n"
            ),
            "java-svc/Consumer.java": (
                "package com.acme;\n"
                "import org.springframework.kafka.annotation.KafkaListener;\n"
                "import org.springframework.amqp.rabbit.annotation.RabbitListener;\n"
                "public class Consumer {\n"
                '    private static final String K_TOPIC = "orders.created";\n'
                "\n\n\n"
                "    @KafkaListener(topics = K_TOPIC)\n"
                "    public void onKafkaConst(String p) {}\n"
                "\n\n\n"
                '    @KafkaListener("orders.direct")\n'
                "    public void onKafkaDirect(String p) {}\n"
                "\n\n\n"
                '    @RabbitListener(queues = "q.direct")\n'
                "    public void onRabbitDirect(String p) {}\n"
                "\n\n\n"
                '    @RabbitListener(queues = "rk.invoice")\n'
                "    public void onRabbitQueueAnno(String p) {}\n"
                "\n\n\n"
                '    @RabbitListener(queues = "q.bind", key = "rk.raw")\n'
                "    public void onRabbitBindingKey(String p) {}\n"
                "}\n"
            ),
            # --- Go Kafka (sarama/kafka-go) + RabbitMQ (PublishWithContext/Publish -> Consume) ---
            "go-svc/mq.go": (
                "package mq\n"
                'import ("context"; "github.com/segmentio/kafka-go"; "github.com/IBM/sarama"; amqp "github.com/rabbitmq/amqp091-go")\n'
                'const GoKTopic = "go.kafka.events"\n'
                'const GoRQueue = "go.rabbit.jobs"\n'
                "func goPubKafka() {\n"
                "    _ = kafka.Message{Topic: GoKTopic, Value: nil}\n"
                "}\n"
                "func goPubSarama() {\n"
                '    _ = sarama.ProducerMessage{Topic: "go.sarama.events"}\n'
                "}\n"
                "func goPubRabbit1(ch *amqp.Channel) {\n"
                '    _ = ch.Publish("", "go.rabbit.v1", false, false, amqp.Publishing{})\n'
                "}\n"
                "func goPubRabbit2(ctx context.Context, ch *amqp.Channel) {\n"
                '    _ = ch.PublishWithContext(ctx, "", GoRQueue, false, false, amqp.Publishing{})\n'
                "}\n"
                "func goSubKafka() {\n"
                "    _ = kafka.ReaderConfig{Topic: GoKTopic}\n"
                "}\n"
                "func goSubSarama() {\n"
                '    _ = kafka.ReaderConfig{Topic: "go.sarama.events"}\n'
                "}\n"
                "func goSubRabbit1(ch *amqp.Channel) {\n"
                '    _, _ = ch.Consume("go.rabbit.v1", "", true, false, false, false, nil)\n'
                "}\n"
                "func goSubRabbit2(ch *amqp.Channel) {\n"
                '    _, _ = ch.Consume(GoRQueue, "", true, false, false, false, nil)\n'
                "}\n"
            ),
            # --- JS/TS KafkaJS + amqplib ---
            "node-svc/mq.ts": (
                'import { Kafka } from "kafkajs";\n'
                'import amqp from "amqplib";\n'
                'const JS_TOPIC = "ts.events";\n'
                "async function sendNodeKafka(producer: any) {\n"
                "    await producer.send({ topic: JS_TOPIC, messages: [] });\n"
                "}\n"
                "async function sendNodeRabbit(channel: any) {\n"
                '    await channel.sendToQueue("ts.tasks", Buffer.from("x"));\n'
                "}\n"
                "function handleTsTask(msg: any) {}\n"
                "async function recvNodeKafka(consumer: any) {\n"
                "    await consumer.subscribe({ topic: JS_TOPIC, fromBeginning: true });\n"
                "}\n"
                "async function recvNodeRabbit(channel: any) {\n"
                '    await channel.consume("ts.tasks", handleTsTask);\n'
                "}\n"
            ),
            # --- Python Kafka (produce/AIOKafkaConsumer/subscribe) + RabbitMQ positional & kw ---
            "py-svc/mq.py": (
                "from aiokafka import AIOKafkaConsumer\n"
                "import pika\n"
                'PY_K_TOPIC = "py.aiokafka"\n'
                "def py_pub_k1(producer):\n"
                "    producer.produce(topic=PY_K_TOPIC, value=b'1')\n"
                "def py_pub_k2(producer):\n"
                '    producer.send("py.sub.topic", b"2")\n'
                "def py_pub_r1(channel):\n"
                '    channel.basic_publish("", "py.pos.queue", b"3")\n'
                "def py_pub_r2(channel):\n"
                '    channel.basic_publish(exchange="", routing_key="py.kw.queue", body=b"4")\n'
                "def handle_py_pos(ch, method, props, body):\n"
                "    return body\n"
                "def handle_py_kw(ch, method, props, body):\n"
                "    return body\n"
                "def py_sub_k1():\n"
                "    return AIOKafkaConsumer(PY_K_TOPIC)\n"
                "def py_sub_k2(consumer):\n"
                '    consumer.subscribe(topics=["py.sub.topic"])\n'
                "def py_sub_r1(channel):\n"
                '    channel.basic_consume("py.pos.queue", handle_py_pos)\n'
                "def py_sub_r2(channel):\n"
                '    channel.basic_consume(queue="py.kw.queue", on_message_callback=handle_py_kw)\n'
                "def py_pub_kw_direct(producer, notifier_bus):\n"
                '    producer.produce("py.direct.k", b"5")\n'
                '    notifier_bus.send("ignored.non_kafka")\n'
                "def py_sub_kw_direct():\n"
                '    return AIOKafkaConsumer("py.direct.k")\n'
            ),
            # --- Negative controls: Redis pubsub, Celery tasks, HTTP/WS non-MQ receivers ---
            "neg-svc/non_mq.py": (
                "def send_non_mq(response, ws, mailer, redis_client, celery_task):\n"
                '    response.send("orders.created")\n'
                '    ws.send("go.kafka.events")\n'
                '    mailer.send("ts.events")\n'
                '    redis_client.publish("redis.channel", "payload")\n'
                '    celery_task.delay("celery.arg")\n'
                '    celery_task.apply_async(args=["celery.arg"])\n'
                "def recv_redis(pubsub):\n"
                '    pubsub.subscribe("redis.channel")\n'
            ),
            "neg-svc/no_hint.ts": (
                "function sendPlain(obj: any) {\n"
                '    obj.send({ topic: "ts.events" });\n'
                "}\n"
            ),
        },
    )

    idx = CodeIndex(repo, db_path=repo / ".code_index.db")
    idx.build()
    try:
        graph = call_chain_engine.CallSupergraph.from_code_index(idx)
    finally:
        idx.close()

    mq_edges = [
        e for edges in graph.out_edges.values() for e in edges if e.edge_kind == "message_queue"
    ]
    details = {e.detail for e in mq_edges}

    assert {
        "kafka:orders.created",
        "kafka:orders.direct",
        "rabbitmq:q.direct",
        "rabbitmq:rk.invoice",
        "rabbitmq:rk.raw",
        "kafka:go.kafka.events",
        "kafka:go.sarama.events",
        "rabbitmq:go.rabbit.v1",
        "rabbitmq:go.rabbit.jobs",
        "kafka:ts.events",
        "rabbitmq:ts.tasks",
        "kafka:py.aiokafka",
        "kafka:py.sub.topic",
        "rabbitmq:py.pos.queue",
        "rabbitmq:py.kw.queue",
    } <= details

    # Negative controls: non-MQ / Redis / unhinted TS must NOT emit message_queue edges
    for e in mq_edges:
        src_sym = graph.symbols[e.src_id]
        assert not src_sym.file_path.startswith("neg-svc/"), f"Unexpected edge from {src_sym}"
        assert "redis" not in (e.detail or "")
        assert "celery" not in (e.detail or "")
        assert e.confidence == pytest.approx(0.88)

    meta = getattr(graph, "_bridge_metadata", {}).get("cross_service_bridges", [])
    assert meta and any(m["channel"] == "ts.tasks" and m["family"] == "rabbitmq" for m in meta)


def test_mq_bridges_respects_max_impls_and_edge_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "budget_repo"
    _write_repo(
        repo,
        {
            "pub.py": (
                "from kafka import KafkaProducer\n"
                "def pub(producer):\n"
                '    producer.send("t1", 1)\n'
            ),
            "sub.py": (
                "from kafka import KafkaConsumer\n"
                "def s1(producer):\n"
                '    producer.send("t1", 1)\n'
                '    KafkaConsumer("t1")\n'
                "def s2():\n"
                '    KafkaConsumer("t1")\n'
                "def s3():\n"
                '    KafkaConsumer("t1")\n'
            ),
        },
    )
    idx = CodeIndex(repo, db_path=repo / ".code_index.db")
    idx.build()
    try:
        graph = call_chain_engine.CallSupergraph.from_code_index(idx)
    finally:
        idx.close()

    # Clear initial bridge edges (including _edge_keys) so we can test max_impls and MAX_EDGES_PER_FAMILY
    for sid in list(graph.out_edges):
        graph.out_edges[sid] = [e for e in graph.out_edges[sid] if e.edge_kind != "message_queue"]
    graph.in_edges.clear()
    graph._edge_keys = {k for k in graph._edge_keys if k[2] != "message_queue"}

    pub_syms = [graph.symbols[sid] for sid in graph.by_file["pub.py"]]
    sub_syms = sorted(
        (graph.symbols[sid] for sid in graph.by_file["sub.py"]),
        key=lambda s: s.line_start,
    )
    empty_sym = SimpleNamespace(
        symbol_id="empty_fn",
        qualified_name="empty_fn",
        kind="function",
        is_declaration=False,
        line_start=50,
        line_end=55,
    )
    clean_by_file = {
        "pub.py": ("python", [*pub_syms, empty_sym], Path(repo / "pub.py").read_text()),
        "sub.py": ("python", sub_syms, Path(repo / "sub.py").read_text()),
    }

    added_capped_impls = _apply_mq_bridges(graph, clean_by_file, max_impls=2)
    # pub -> s1, s2 (2 edges) and s1 -> s2 (1 edge; s1 -> s1 self-loop skipped)
    assert added_capped_impls == 3
    pub_id = pub_syms[0].symbol_id
    pub_dsts = [
        graph.symbols[e.dst_id].name
        for e in graph.out_edges.get(pub_id, ())
        if e.edge_kind == "message_queue"
    ]
    assert pub_dsts == ["s1", "s2"]
    s1_dsts = [
        graph.symbols[e.dst_id].name
        for e in graph.out_edges.get(sub_syms[0].symbol_id, ())
        if e.edge_kind == "message_queue"
    ]
    assert s1_dsts == ["s2"]

    for sid in list(graph.out_edges):
        graph.out_edges[sid] = [e for e in graph.out_edges[sid] if e.edge_kind != "message_queue"]
    graph.in_edges.clear()
    graph._edge_keys = {k for k in graph._edge_keys if k[2] != "message_queue"}
    monkeypatch.setattr(cross_service_bridges, "MAX_EDGES_PER_FAMILY", 1)
    added_budget = _apply_mq_bridges(graph, clean_by_file, max_impls=5)
    assert added_budget == 1
