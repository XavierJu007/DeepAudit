import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

async function loadChromium() {
  if (process.env.PLAYWRIGHT_CORE_PATH) {
    const mod = await import(pathToFileURL(process.env.PLAYWRIGHT_CORE_PATH).href);
    return mod.chromium;
  }
  try {
    return (await import("playwright-core")).chromium;
  } catch {
    return (await import("playwright")).chromium;
  }
}

const chromium = await loadChromium();
const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, "..");
const BASE = process.env.E2E_BASE_URL || "http://127.0.0.1:5173";
const API = `${BASE}/api/v1`;
const OUT_DIR = process.env.E2E_OUT_DIR || path.join(os.tmpdir(), "shadowlens-e2e");
const ADMIN_USER = process.env.E2E_ADMIN_USER || "Nornelle";
const ADMIN_EMAIL = process.env.E2E_ADMIN_EMAIL || "nornelle@shadowlens.dev";
const ADMIN_PASS = process.env.E2E_ADMIN_PASS || "Nornelle@2026";
fs.mkdirSync(OUT_DIR, { recursive: true });

function assert(cond, msg) {
  if (!cond) throw new Error(`ASSERT_FAILED: ${msg}`);
}

async function auditDom(page) {
  return page.evaluate(() => {
    const isVisible = (el) => {
      if (!(el instanceof Element)) return false;
      if (el.closest('[aria-hidden="true"], .sr-only')) return false;
      const st = getComputedStyle(el);
      if (st.display === "none" || st.visibility === "hidden" || parseFloat(st.opacity) === 0) return false;
      const r = el.getBoundingClientRect();
      return r.width > 1 && r.height > 1;
    };
    const label = (el) => {
      const txt = (el.textContent || el.getAttribute("aria-label") || el.tagName).replace(/\s+/g, " ").trim();
      return `${el.tagName.toLowerCase()} "${txt.slice(0, 40)}"`;
    };
    const issues = [];
    const docOverflow = document.documentElement.scrollWidth > window.innerWidth + 2;
    const cyberCards = document.querySelectorAll(".cyber-card").length;

    const clipSeen = new Set();
    for (const el of document.querySelectorAll("button, a, [role='tab'], h1, h2, h3, select, input, label, span")) {
      if (!isVisible(el)) continue;
      if (el.tagName === "SPAN" && (el.children.length > 0 || !el.textContent?.trim())) continue;
      const stEl = getComputedStyle(el);
      if (stEl.position === "fixed" || stEl.position === "sticky") continue;
      const r = el.getBoundingClientRect();
      let parent = el.parentElement;
      while (parent && parent !== document.body && parent !== document.documentElement) {
        const pst = getComputedStyle(parent);
        if ((pst.overflowX === "auto" || pst.overflowX === "scroll") && el.closest("pre")) break;
        const clipsX = pst.overflowX === "hidden" || pst.overflowX === "clip";
        const clipsY = pst.overflowY === "hidden" || pst.overflowY === "clip";
        if (clipsX || clipsY) {
          const pr = parent.getBoundingClientRect();
          if (pr.width > 1 && pr.height > 1) {
            const overRight = clipsX ? Math.round(r.right - pr.right) : 0;
            const overLeft = clipsX ? Math.round(pr.left - r.left) : 0;
            const overBottom = clipsY ? Math.round(r.bottom - pr.bottom) : 0;
            if ((overRight > 3 || overLeft > 3 || overBottom > 3) && !clipSeen.has(el)) {
              const isClipText = pst.textOverflow === "ellipsis" && el === parent;
              if (!isClipText && !(el.tagName === "SPAN" && parent.matches("button, a, [role='tab']"))) {
                if (!el.closest("[data-decorative='true'], canvas, svg, .nixie-tube-shell, .animate-pulse, .animate-spin")) {
                  clipSeen.add(el);
                  issues.push({ type: "CLIPPED", el: label(el), overRight, overLeft, overBottom });
                }
              }
            }
          }
          break;
        }
        parent = parent.parentElement;
      }
    }

    for (const el of document.querySelectorAll("h1, h2, h3, button, [role='tab']")) {
      if (!isVisible(el) || el.closest(".sr-only, [data-decorative='true']")) continue;
      const r = el.getBoundingClientRect();
      if (el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 3 && r.width > 20) {
        const st = getComputedStyle(el);
        if (st.overflowX === "hidden" || st.overflowX === "clip" || st.textOverflow === "ellipsis" || st.whiteSpace === "nowrap") {
          issues.push({ type: "TRUNCATED", el: label(el), sw: el.scrollWidth, cw: el.clientWidth });
        }
      }
    }

    const interactive = Array.from(document.querySelectorAll("button, a[href], [role='tab'], input:not([type='hidden']), select"))
      .filter((el) => isVisible(el) && !el.closest(".sr-only, [role='dialog']"));
    for (let i = 0; i < interactive.length; i++) {
      const a = interactive[i];
      const ar = a.getBoundingClientRect();
      for (let j = i + 1; j < interactive.length; j++) {
        const b = interactive[j];
        if (a.contains(b) || b.contains(a)) continue;
        const br = b.getBoundingClientRect();
        const ox = Math.min(ar.right, br.right) - Math.max(ar.left, br.left);
        const oy = Math.min(ar.bottom, br.bottom) - Math.max(ar.top, br.top);
        if (ox > 3 && oy > 3) {
          issues.push({ type: "OVERLAP", a: label(a), b: label(b), ox: Math.round(ox), oy: Math.round(oy) });
        }
      }
    }

    return { docOverflow, cyberCards, issues };
  });
}

async function apiJson(pathname, { method = "GET", token, body, form } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  let payload;
  if (form) {
    headers["Content-Type"] = "application/x-www-form-urlencoded";
    payload = new URLSearchParams(form).toString();
  } else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  const resp = await fetch(`${API}${pathname}`, { method, headers, body: payload });
  const text = await resp.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: resp.status, text, json, headers: resp.headers };
}

async function waitForBackend() {
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch("http://127.0.0.1:8000/health");
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error("Backend /health timeout");
}

function seedAndCleanupDbTasks(action, arg = "") {
  const py = `
import asyncio, json, sys, uuid
from datetime import datetime, timedelta, UTC
from sqlalchemy import delete
from app.db.session import AsyncSessionLocal
from app.models.audit import AuditTask, AuditIssue
from app.models.agent_task import AgentTask
from app.models.finding_review import FindingReview
from app.models.task_control import TaskControlEvent
from app.models.project import Project
from app.models.user import User
from sqlalchemy import select

async def main():
    action = sys.argv[1]
    async with AsyncSessionLocal() as db:
        if action == "seed":
            user = await db.scalar(select(User).where(User.email == "${ADMIN_EMAIL}"))
            proj = Project(id=str(uuid.uuid4()), name="e2e-sarif-proj", description="Temporary E2E SARIF/Diff project", source_type="zip", owner_id=user.id, is_active=True)
            db.add(proj)
            now = datetime.now(UTC)
            t1 = AuditTask(id=str(uuid.uuid4()), project_id=proj.id, created_by=user.id, task_type="zip", status="completed", total_files=2, scanned_files=2, issues_count=2, created_at=now - timedelta(hours=2), completed_at=now - timedelta(hours=2))
            t2 = AuditTask(id=str(uuid.uuid4()), project_id=proj.id, created_by=user.id, task_type="zip", status="completed", total_files=2, scanned_files=2, issues_count=2, created_at=now - timedelta(hours=1), completed_at=now - timedelta(hours=1))
            at1 = AgentTask(id=str(uuid.uuid4()), project_id=proj.id, created_by=user.id, name="e2e-steering-task", status="running")
            db.add_all([t1, t2, at1])
            await db.flush()
            # Persistent issue (shifted line number), Fixed issue, New issue (with synthetic secret to verify SARIF redaction)
            db.add_all([
                AuditIssue(task_id=t1.id, file_path="app/db.py", line_number=10, issue_type="security", severity="high", title="Raw SQL query", message="Raw SQL interpolation", code_snippet="cursor.execute(f'SELECT * FROM t WHERE id={uid}')", status="open"),
                AuditIssue(task_id=t1.id, file_path="app/old.py", line_number=5, issue_type="security", severity="medium", title="Legacy weak hash", message="MD5 hash used", code_snippet="hashlib.md5(data)", status="open"),
                AuditIssue(task_id=t2.id, file_path="app/db.py", line_number=18, issue_type="security", severity="high", title="Raw SQL query", message="Raw SQL interpolation", code_snippet="cursor.execute(f'SELECT * FROM t WHERE id={uid}')", status="open"),
                AuditIssue(task_id=t2.id, file_path="app/new.py", line_number=22, issue_type="security", severity="critical", title="Hardcoded token", message="Exposed AWS key AKIAIOSFODNN7EXAMPLE", code_snippet="token = 'AKIAIOSFODNN7EXAMPLE'", status="open"),
            ])
            await db.commit()
            print(json.dumps({"project_id": proj.id, "t1": t1.id, "t2": t2.id, "at1": at1.id}))
        elif action == "cleanup":
            ids = json.loads(sys.argv[2])
            await db.execute(delete(FindingReview).where(FindingReview.project_id == ids["project_id"]))
            await db.execute(delete(TaskControlEvent).where(TaskControlEvent.task_id == ids["at1"]))
            await db.execute(delete(AgentTask).where(AgentTask.id == ids["at1"]))
            await db.execute(delete(AuditIssue).where(AuditIssue.task_id.in_([ids["t1"], ids["t2"]])))
            await db.execute(delete(AuditTask).where(AuditTask.id.in_([ids["t1"], ids["t2"]])))
            await db.execute(delete(Project).where(Project.id == ids["project_id"]))
            await db.commit()
            print("CLEANED")

asyncio.run(main())
`;
  const out = execFileSync(path.join(REPO_ROOT, "backend/.venv/bin/python"), ["-c", py, action, arg], {
    cwd: path.join(REPO_ROOT, "backend"),
    encoding: "utf-8",
  }).trim();
  return out;
}

await waitForBackend();
const consoleErrors = [];
const pageErrors = [];
const server5xx = [];
const layoutIssues = [];
let createdProjectId = null;
let seededIds = null;

const browser = await chromium.launch({ headless: true });
try {
  // === 1. Invalid login + Dual login (username + email) ===
  const badLogin = await apiJson("/auth/login", { method: "POST", form: { username: ADMIN_USER, password: "wrong-password" } });
  assert(badLogin.status === 400 || badLogin.status === 401, `expected bad login 400/401, got ${badLogin.status}`);
  console.log("[PASS] 1a. Invalid login rejected:", badLogin.status);

  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  page.on("pageerror", (e) => pageErrors.push(String(e)));
  page.on("console", (m) => {
    const t = m.text();
    if (m.type() === "error" && !t.includes("fonts.googleapis") && !t.includes("fonts.gstatic") && !t.includes("Failed to load resource")) {
      consoleErrors.push(t);
    }
  });
  page.on("response", (r) => {
    if (r.status() >= 500) server5xx.push(`${r.status()} ${r.url()}`);
  });

  await page.addInitScript(() => {
    localStorage.setItem("shadowlens-theme", "nixie");
    localStorage.setItem("deepaudit_ui_lang", "en");
  });

  // UI login with USERNAME "Nornelle"
  await page.goto(`${BASE}/login`, { waitUntil: "domcontentloaded" });
  await page.waitForSelector('input[name="username"]');
  await page.screenshot({ path: path.join(OUT_DIR, "live_login_nixie.png") });
  await page.fill('input[name="username"]', ADMIN_USER);
  await page.fill('input[type="password"]', ADMIN_PASS);
  await page.click('button[type="submit"]');
  await page.waitForURL((u) => !u.pathname.includes("/login"), { timeout: 15000 });
  await page.waitForTimeout(900);
  const token = await page.evaluate(() => localStorage.getItem("access_token") || sessionStorage.getItem("access_token"));
  assert(Boolean(token), "token missing after UI username login");
  console.log("[PASS] 1b. UI login via username Nornelle");

  // API login with email
  const emailLogin = await apiJson("/auth/login", { method: "POST", form: { username: ADMIN_EMAIL, password: ADMIN_PASS } });
  assert(emailLogin.status === 200 && emailLogin.json?.access_token, "email login failed");
  console.log("[PASS] 1c. Email login via nornelle@shadowlens.dev");

  // === 2. Command Palette (Control+k) navigation & theme switch ===
  await page.keyboard.press("Control+k");
  await page.waitForSelector('[role="dialog"]', { timeout: 5000 });
  await page.screenshot({ path: path.join(OUT_DIR, "live_cmd_palette_nixie.png") });
  const input = page.locator('[role="dialog"] input');
  await input.fill("Dashboard");
  await page.waitForTimeout(200);
  await page.keyboard.press("Enter");
  await page.waitForURL((u) => u.pathname.includes("/dashboard"), { timeout: 10000 });
  console.log("[PASS] 2. Command Palette Ctrl+K opened and navigated to /dashboard");

  // === 3. Real Project CRUD -> Recycle Bin -> Restore -> Permanent Delete ===
  const projName = `e2e-live-${Date.now()}`;
  const created = await apiJson("/projects/", {
    method: "POST",
    token,
    body: { name: projName, description: "Live E2E test project", source_type: "zip" },
  });
  assert(created.status === 200 || created.status === 201, `project create failed: ${created.status} ${created.text}`);
  createdProjectId = created.json.id;

  await page.goto(`${BASE}/projects/${createdProjectId}`, { waitUntil: "domcontentloaded" });
  await page.waitForTimeout(1000);
  const projText = await page.locator("body").innerText();
  assert(projText.includes(projName), "project detail did not render live project name");

  const updated = await apiJson(`/projects/${createdProjectId}`, {
    method: "PUT",
    token,
    body: { description: "Updated E2E description" },
  });
  assert(updated.status === 200 && updated.json.description === "Updated E2E description", "project update failed");

  const softDel = await apiJson(`/projects/${createdProjectId}`, { method: "DELETE", token });
  assert(softDel.status === 200, `soft delete failed: ${softDel.status}`);
  await page.goto(`${BASE}/recycle-bin`, { waitUntil: "domcontentloaded" });
  await page.waitForTimeout(900);
  assert((await page.locator("body").innerText()).includes(projName), "soft-deleted project missing from /recycle-bin");

  const restored = await apiJson(`/projects/${createdProjectId}/restore`, { method: "POST", token });
  assert(restored.status === 200, `restore failed: ${restored.status}`);
  const permDel = await apiJson(`/projects/${createdProjectId}/permanent`, { method: "DELETE", token });
  assert(permDel.status === 200, `permanent delete failed: ${permDel.status} ${permDel.text}`);
  createdProjectId = null;
  console.log("[PASS] 3. Live Project CRUD -> soft-delete -> recycle bin -> restore -> permanent cleanup");

  // === 4. Seeded /audit-rules & /prompts ===
  await page.goto(`${BASE}/audit-rules`, { waitUntil: "domcontentloaded" });
  await page.waitForTimeout(900);
  assert((await page.locator("body").innerText()).length > 100, "audit-rules empty");
  await page.goto(`${BASE}/prompts`, { waitUntil: "domcontentloaded" });
  await page.waitForTimeout(900);
  assert((await page.locator("body").innerText()).length > 100, "prompts empty");
  console.log("[PASS] 4. Live /audit-rules & /prompts loaded from PostgreSQL");

  // === 5. Masking preview & Data Retention preview ===
  const maskRes = await apiJson("/config/masking-preview", {
    method: "POST",
    token,
    body: {
      text: "aws=AKIAIOSFODNN7EXAMPLE contact=alice@example.org",
      maskingConfig: { enabled: true, secrets: true, personal: true, categories: { credentials: true, privateKeys: true, authorization: true, webhooks: true, email: true, phone: true, idCard: false, bankCard: false, privateIp: true }, words: [], allow: [], skipLocal: false },
    },
  });
  assert(maskRes.status === 200, `masking preview failed: ${maskRes.status} ${maskRes.text}`);
  assert(!maskRes.json.masked.includes("AKIAIOSFODNN7EXAMPLE"), "AWS key leaked in masking preview");
  assert(maskRes.json.roundtripOk === true, `masking roundtrip failed: ${maskRes.text}`);

  const retRes = await apiJson("/database/retention/preview", {
    method: "POST",
    token,
    body: { task_days: 90, recycle_bin_days: 30, audit_log_days: 180 },
  });
  assert(retRes.status === 200 && typeof retRes.json.total === "number", "retention preview failed");
  console.log("[PASS] 5. Real masking preview (redacted + roundtrip_ok=true) & retention preview");

  // === 6. Live /admin Users & Security Audit Logs ===
  await page.goto(`${BASE}/admin`, { waitUntil: "domcontentloaded" });
  await page.waitForTimeout(900);
  const adminUsersText = await page.locator("body").innerText();
  assert(adminUsersText.includes(ADMIN_USER) && adminUsersText.includes(ADMIN_EMAIL), "admin user missing");
  const auditTab = page.getByRole("tab", { name: /audit logs|审计日志/i });
  await auditTab.click();
  await page.waitForTimeout(900);
  await page.screenshot({ path: path.join(OUT_DIR, "live_admin_audit_logs.png") });
  const logsText = await page.locator("body").innerText();
  assert(logsText.includes("auth.login") && logsText.includes("project.create"), "expected audit log actions missing");
  assert(!logsText.includes(ADMIN_PASS), "PLAINTEXT PASSWORD IN AUDIT LOGS!");
  console.log("[PASS] 6. Live /admin User Management & Security Audit Logs (zero plaintext password)");

  // === 7. Real DB-seeded Task /diff + /export/sarif + CI gate CLI ===
  seededIds = JSON.parse(seedAndCleanupDbTasks("seed"));
  const diffRes = await apiJson(`/tasks/${seededIds.t2}/diff`, { token });
  assert(diffRes.status === 200, `diff API failed: ${diffRes.status} ${diffRes.text}`);
  assert(diffRes.json.baseline_task_id === seededIds.t1, "auto-baseline mismatch");
  assert(diffRes.json.summary.new_count === 1 && diffRes.json.summary.fixed_count === 1 && diffRes.json.summary.persistent_count === 1, `unexpected diff summary: ${JSON.stringify(diffRes.json.summary)}`);

  const sarifRes = await apiJson(`/tasks/${seededIds.t2}/export/sarif`, { token });
  assert(sarifRes.status === 200, `sarif API failed: ${sarifRes.status}`);
  assert(sarifRes.headers.get("content-type")?.includes("application/sarif+json"), "wrong sarif content-type");
  assert(sarifRes.json?.version === "2.1.0", "invalid sarif version");
  assert(!sarifRes.text.includes("AKIAIOSFODNN7EXAMPLE"), "AWS key leaked in SARIF export!");

  const sarifPath = path.join(OUT_DIR, "live_export.sarif");
  fs.writeFileSync(sarifPath, sarifRes.text, "utf-8");
  let gateExit = 0;
  try {
    execFileSync("python3", [path.join(REPO_ROOT, "scripts/shadowlens_ci_gate.py"), "--sarif", sarifPath, "--fail-on", "critical"], { stdio: "pipe" });
  } catch (e) {
    gateExit = e.status ?? -1;
  }
  assert(gateExit === 2, `expected CI gate exit 2 on critical finding, got ${gateExit}`);
  execFileSync("python3", [path.join(REPO_ROOT, "scripts/shadowlens_ci_gate.py"), "--sarif", sarifPath, "--fail-on", "low"], { stdio: "pipe" });

  await page.goto(`${BASE}/tasks/${seededIds.t2}`, { waitUntil: "domcontentloaded" });
  await page.waitForTimeout(1000);
  const diffBtn = page.getByRole("button", { name: /compare baseline|对比基线/i });
  await diffBtn.click();
  await page.waitForTimeout(800);
  await page.screenshot({ path: path.join(OUT_DIR, "live_task_diff_nixie.png") });
  console.log("[PASS] 7. Live Task /diff (1 new / 1 fixed / 1 persistent) + redacted SARIF 2.1.0 + CI gate CLI (exit 2 / 0)");

  // === 8. v6 Research Workbench (Engine Doctor, MCP, Route Matrix, Steering, FP Memory, Patch Verify) ===
  const doctorRes = await apiJson("/system/runtime-health", { token });
  assert(doctorRes.status === 200 && doctorRes.json?.docker?.available === true, `runtime-health failed: ${doctorRes.status}`);
  assert(Array.isArray(doctorRes.json?.sandbox_profiles) && doctorRes.json.sandbox_profiles.length === 4, "expected 4 sandbox profiles");

  const mcpInit = await apiJson("/mcp", {
    method: "POST",
    token,
    body: { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "e2e", version: "1.0" } } },
  });
  assert(mcpInit.status === 200 && mcpInit.json?.result?.protocolVersion === "2025-03-26", "MCP initialize failed");
  const mcpTools = await apiJson("/mcp", {
    method: "POST",
    token,
    body: { jsonrpc: "2.0", id: 2, method: "tools/list" },
  });
  assert(mcpTools.status === 200 && mcpTools.json?.result?.tools?.length === 7, "MCP tools/list expected 7 tools");

  await page.goto(`${BASE}/settings`, { waitUntil: "domcontentloaded" });
  await page.waitForTimeout(800);
  await page.getByRole("tab", { name: /engine doctor|运行环境/i }).click();
  await page.waitForTimeout(900);
  const doctorDom = await auditDom(page);
  assert(!doctorDom.docOverflow && doctorDom.cyberCards === 0 && doctorDom.issues.length === 0, `Engine Doctor layout issues: ${JSON.stringify(doctorDom)}`);
  await page.screenshot({ path: path.join(OUT_DIR, "live_engine_doctor.png") });

  await page.getByRole("tab", { name: /mcp/i }).click();
  await page.waitForTimeout(700);
  const mcpDom = await auditDom(page);
  assert(!mcpDom.docOverflow && mcpDom.cyberCards === 0 && mcpDom.issues.length === 0, `MCP Settings layout issues: ${JSON.stringify(mcpDom)}`);
  await page.screenshot({ path: path.join(OUT_DIR, "live_mcp_settings.png") });

  // Create ZIP fixture for live Route Matrix + Test Profile + Patch Verify API
  const zipTmpPath = path.join(OUT_DIR, "v6_route_smoke.zip");
  execFileSync("python3", ["-c", `
import zipfile, sys
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("api.py", '''from fastapi import APIRouter, Depends

router = APIRouter(prefix="/api/v1/items")

def get_current_user():
    return {"id": "u1"}

def require_admin():
    return {"role": "admin"}

@router.get("/")
def list_items(user=Depends(get_current_user)):
    return []

@router.post("/")
def create_item(user=Depends(require_admin)):
    return {"ok": True}

@router.delete("/{item_id}")
def delete_item(item_id: str):
    return {"deleted": item_id}
''')
    zf.writestr("calc.py", "def add(a, b):\\n    return a + b\\n")
    zf.writestr("test_calc.py", "import unittest\\nfrom calc import add\\nclass T(unittest.TestCase):\\n    def test_add(self):\\n        self.assertEqual(add(2, 3), 5)\\n")
`, zipTmpPath]);
  const zipBytes = fs.readFileSync(zipTmpPath);
  const formData = new FormData();
  formData.append("file", new Blob([zipBytes], { type: "application/zip" }), "v6_route_smoke.zip");
  const upZip = await fetch(`${API}/projects/${seededIds.project_id}/zip`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}` },
    body: formData,
  });
  assert(upZip.status === 200, `ZIP upload for Route Matrix failed: ${upZip.status}`);
  fs.unlinkSync(zipTmpPath);

  const rmRes = await apiJson(`/projects/${seededIds.project_id}/route-matrix`, { token });
  assert(rmRes.status === 200 && rmRes.json?.summary?.total_routes === 3, `route-matrix failed: ${rmRes.status} ${rmRes.text}`);
  assert(rmRes.json.summary.anomalies >= 1, `expected missing_guard anomaly in route matrix: ${rmRes.text}`);

  await page.goto(`${BASE}/projects/${seededIds.project_id}`, { waitUntil: "domcontentloaded" });
  await page.waitForTimeout(800);
  await page.getByRole("tab", { name: /route.*authz|route matrix|路由权限|路由矩阵/i }).click();
  await page.waitForTimeout(1000);
  const rmText = await page.locator("body").innerText();
  assert(rmText.includes("/api/v1/items"), "Route Matrix UI missing extracted routes");
  const rmDom = await auditDom(page);
  assert(!rmDom.docOverflow && rmDom.cyberCards === 0 && rmDom.issues.length === 0, `Route Matrix layout issues: ${JSON.stringify(rmDom)}`);
  await page.screenshot({ path: path.join(OUT_DIR, "live_route_matrix.png") });

  // Test Profile CRUD + Patch Verify API
  const profCreate = await apiJson(`/projects/${seededIds.project_id}/test-profiles`, {
    method: "POST",
    token,
    body: { name: "e2e-py-unit", docker_image: "python:3.12-slim-bookworm", command_argv: ["python3", "-m", "unittest", "discover", "-s", "."], working_subdir: ".", timeout_seconds: 60, network_disabled: true },
  });
  assert(profCreate.status === 200 || profCreate.status === 201, `test-profile create failed: ${profCreate.status} ${profCreate.text}`);
  const profId = profCreate.json.id;
  const profList = await apiJson(`/projects/${seededIds.project_id}/test-profiles`, { token });
  assert(profList.status === 200 && profList.json.profiles.some((p) => p.id === profId), "created profile missing");
  const verifyRes = await apiJson(`/projects/${seededIds.project_id}/verify-patch`, {
    method: "POST",
    token,
    body: { patch: "--- a/calc.py\n+++ b/calc.py\n@@ -1,2 +1,2 @@\n def add(a, b):\n-    return a + b\n+    return int(a) + int(b)\n", profile_id: profId },
  });
  assert(verifyRes.status === 200 && verifyRes.json?.outcome === "TESTS_PASSED", `verify-patch failed: ${verifyRes.status} ${verifyRes.text}`);
  const profDel = await apiJson(`/projects/${seededIds.project_id}/test-profiles/${profId}`, { method: "DELETE", token });
  assert(profDel.status === 200 && profDel.json?.deleted === true, "test-profile delete failed");

  // Steering Control API
  const ctrlPost = await apiJson(`/agent-tasks/${seededIds.at1}/control`, {
    method: "POST",
    token,
    body: { action: "STEER", directive: "Prioritize authz bypass checks on delete_item" },
  });
  assert(ctrlPost.status === 200 || ctrlPost.status === 201, `steering POST failed: ${ctrlPost.status} ${ctrlPost.text}`);
  const ctrlList = await apiJson(`/agent-tasks/${seededIds.at1}/control`, { token });
  assert(ctrlList.status === 200 && ctrlList.json.length >= 1 && ctrlList.json[0].action === "STEER", "steering GET mismatch");

  // FP Memory review API (never hides finding!)
  const t1Issues = await apiJson(`/tasks/${seededIds.t1}/issues`, { token });
  const sqlIssue1 = t1Issues.json.find((i) => i.title === "Raw SQL query");
  const fpReview = await apiJson(`/tasks/${seededIds.t1}/issues/${sqlIssue1.id}`, {
    method: "PATCH",
    token,
    body: { status: "false_positive", note: "E2E parameterized wrapper", remember_fp: true, memory_days: 90 },
  });
  assert(fpReview.status === 200 && fpReview.json?.status === "false_positive", "FP review PATCH failed");
  const t2Issues = await apiJson(`/tasks/${seededIds.t2}/issues`, { token });
  const sqlIssue2 = t2Issues.json.find((i) => i.title === "Raw SQL query");
  assert(sqlIssue2 && sqlIssue2.needs_reconfirmation === true && sqlIssue2.historical_review?.to_status === "false_positive", `FP memory annotation missing: ${JSON.stringify(sqlIssue2)}`);
  console.log("[PASS] 8. Live v6 Research Workbench (Engine Doctor, MCP HTTP, Route Matrix + anomaly, Test Profiles, Patch Verify TESTS_PASSED, Steering, FP Memory)");

  // === 9. Live v7 Offline Vulnerability DB + 3-Depth Audit Selector ===
  const vdbStats = await apiJson("/vuln-db/stats", { token });
  assert(vdbStats.status === 200 && vdbStats.json?.builtin_patterns >= 210 && vdbStats.json?.builtin_cves >= 210, `vuln-db stats failed: ${vdbStats.status} ${vdbStats.text}`);
  const vdbPatterns = await apiJson("/vuln-db/patterns?language=python&limit=10", { token });
  assert(vdbPatterns.status === 200 && vdbPatterns.json?.items?.length >= 1, "vuln-db patterns query failed");
  const vdbCves = await apiJson("/vuln-db/cves?ecosystem=PyPI&limit=10", { token });
  assert(vdbCves.status === 200 && vdbCves.json?.items?.length >= 1, "vuln-db cves query failed");

  // Live admin OSV JSON bundle import -> verify search -> delete cleanup
  const osvPayload = JSON.stringify({
    id: "GHSA-e2e-v7-smoke-0001",
    aliases: ["CVE-2099-00001"],
    summary: "E2E smoke offline advisory for ShadowLens v7",
    severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
    affected: [{
      package: { ecosystem: "PyPI", name: "shadowlens-e2e-pkg" },
      ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2.0.0" }] }],
    }],
  });
  const osvForm = new FormData();
  osvForm.append("file", new Blob([osvPayload], { type: "application/json" }), "e2e_osv_smoke.json");
  const vdbImport = await fetch(`${API}/vuln-db/import`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}` },
    body: osvForm,
  });
  const vdbImportText = await vdbImport.text();
  assert(vdbImport.status === 200, `vuln-db import failed: ${vdbImport.status} ${vdbImportText}`);
  const vdbImportJson = JSON.parse(vdbImportText);
  const bundleId = vdbImportJson?.bundle?.id;
  assert(bundleId && vdbImportJson.imported_count === 1, `unexpected import result: ${vdbImportText}`);
  const vdbSearchImported = await apiJson("/vuln-db/cves?package=shadowlens-e2e-pkg", { token });
  assert(vdbSearchImported.status === 200 && vdbSearchImported.json?.items?.some((c) => c.id === "GHSA-e2e-v7-smoke-0001"), "imported OSV entry not searchable");
  const vdbDel = await apiJson(`/vuln-db/bundles/${bundleId}`, { method: "DELETE", token });
  assert(vdbDel.status === 200 && vdbDel.json?.deleted === true, "vuln-db bundle delete failed");

  // UI: /audit-rules -> Offline Vulnerability Library tab
  await page.goto(`${BASE}/audit-rules`, { waitUntil: "domcontentloaded" });
  await page.waitForTimeout(800);
  await page.getByRole("tab", { name: /offline vulnerability|离线漏洞库/i }).click();
  await page.waitForTimeout(900);
  const vdbText = await page.locator("body").innerText();
  assert(vdbText.includes("CWE-89") || vdbText.includes("SQL"), "Offline Vuln DB UI missing code patterns");
  const vdbDom = await auditDom(page);
  assert(!vdbDom.docOverflow && vdbDom.cyberCards === 0 && vdbDom.issues.length === 0, `Offline Vuln DB layout issues: ${JSON.stringify(vdbDom)}`);
  await page.screenshot({ path: path.join(OUT_DIR, "live_offline_vuln_db.png") });

  // UI: CreateAgentTaskDialog 3-Depth selector with Phase 0 Recon note
  await page.goto(`${BASE}/agent-audit?projectId=${encodeURIComponent(seededIds.project_id)}`, { waitUntil: "domcontentloaded" });
  await page.waitForTimeout(1000);
  const dialogText = await page.locator("body").innerText();
  assert(/quick|快审/i.test(dialogText) && /standard|重点精读/i.test(dialogText) && /deep|全量精读/i.test(dialogText), "CreateAgentTaskDialog missing 3-depth selector");
  await page.screenshot({ path: path.join(OUT_DIR, "live_create_audit_depths.png") });
  console.log(`[PASS] 9. Live v7 Offline Vuln DB (${vdbStats.json.builtin_patterns} patterns, ${vdbStats.json.builtin_cves} CVEs, import+search+delete OK) + 3-Depth Audit Selector UI`);

  // === 9b. Live v9 Platform Upgrade (HTML Report, CycloneDX SBOM, Webhook HMAC, Schedule CRUD, Automation UI) ===
  const htmlRep = await fetch(`${API}/agent-tasks/${seededIds.at1}/report?format=html`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  const htmlText = await htmlRep.text();
  assert(htmlRep.status === 200 && (htmlRep.headers.get("content-type") || "").includes("text/html"), `HTML report failed: ${htmlRep.status}`);
  assert((htmlRep.headers.get("content-security-policy") || "").includes("default-src 'none'"), "HTML report missing strict CSP");
  assert(htmlText.includes("shadowlens-data") && !/<script[^>]+src=["']https?:/i.test(htmlText), "HTML report not offline self-contained");

  const sbomRes = await fetch(`${API}/projects/${seededIds.project_id}/sbom`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  const sbomJson = await sbomRes.json();
  assert(sbomRes.status === 200 && sbomJson.bomFormat === "CycloneDX" && sbomJson.specVersion === "1.5", `SBOM failed: ${sbomRes.status}`);

  const whCreate = await apiJson(`/projects/${seededIds.project_id}/webhooks`, {
    method: "POST",
    token,
    body: { provider: "github", name: "e2e-wh", secret: "e2e-test-hmac-secret-12345", audit_profile: "standard" },
  });
  assert(whCreate.status === 200 || whCreate.status === 201, `webhook create failed: ${whCreate.status} ${whCreate.text}`);
  assert(whCreate.json.auto_comment_pr === false && !JSON.stringify(whCreate.json).includes("e2e-test-hmac-secret-12345"), "webhook leaked secret or defaulted auto_comment_pr true");
  const badHook = await fetch(`${API}/webhooks/github/${seededIds.project_id}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-GitHub-Event": "ping", "X-Hub-Signature-256": "sha256=deadbeef" },
    body: JSON.stringify({ zen: "nope" }),
  });
  assert(badHook.status === 401, `bad HMAC webhook should return 401, got ${badHook.status}`);
  const whDel = await apiJson(`/projects/${seededIds.project_id}/webhooks/${whCreate.json.id}`, { method: "DELETE", token });
  assert(whDel.status === 200 || whDel.status === 204, "webhook delete failed");

  const schedCreate = await apiJson(`/projects/${seededIds.project_id}/schedules`, {
    method: "POST",
    token,
    body: { name: "e2e-nightly", cron_expr: "0 2 * * *", audit_profile: "standard", enabled: true },
  });
  assert(schedCreate.status === 200 || schedCreate.status === 201, `schedule create failed: ${schedCreate.status} ${schedCreate.text}`);
  assert(Boolean(schedCreate.json.next_run_at), "schedule missing next_run_at");
  const schedDel = await apiJson(`/projects/${seededIds.project_id}/schedules/${schedCreate.json.id}`, { method: "DELETE", token });
  assert(schedDel.status === 200 || schedDel.status === 204, "schedule delete failed");

  await page.goto(`${BASE}/projects/${seededIds.project_id}`, { waitUntil: "domcontentloaded" });
  await page.waitForTimeout(800);
  await page.getByRole("tab", { name: /automation|自动化/i }).click();
  await page.waitForTimeout(800);
  const autoText = await page.locator("body").innerText();
  assert(/webhook/i.test(autoText) && /sbom|cyclonedx/i.test(autoText), "Automation tab missing expected sections");
  const autoDom = await auditDom(page);
  assert(!autoDom.docOverflow && autoDom.cyberCards === 0 && autoDom.issues.length === 0, `Automation tab layout issues: ${JSON.stringify(autoDom)}`);
  await page.screenshot({ path: path.join(OUT_DIR, "live_automation_ci.png") });
  console.log("[PASS] 9b. Live v9 Platform (Offline HTML OWASP/CWE report + CSP, CycloneDX 1.5 SBOM, Webhook HMAC 401/CRUD, Schedule CRUD, Automation UI)");

  // === 10. Genuine 4-Theme Live Sweep at 1440x900 and 1280x800 ===
  const THEMES = ["nixie", "tactical", "arcade", "daylight"];
  const SWEEP_PAGES = [
    { path: "/dashboard", tag: "dashboard" },
    { path: "/projects", tag: "projects" },
    { path: "/settings", tag: "settings" },
    { path: "/admin", tag: "admin" },
    { path: "/recycle-bin", tag: "recycle_bin" },
  ];
  await ctx.close();
  for (const vp of [{ width: 1440, height: 900 }, { width: 1280, height: 800 }]) {
    for (const theme of THEMES) {
      const tCtx = await browser.newContext({ viewport: vp });
      const tPage = await tCtx.newPage();
      tPage.on("pageerror", (e) => pageErrors.push(String(e)));
      tPage.on("console", (m) => {
        const t = m.text();
        if (m.type() === "error" && !t.includes("fonts.googleapis") && !t.includes("fonts.gstatic") && !t.includes("Failed to load resource")) {
          consoleErrors.push(t);
        }
      });
      tPage.on("response", (r) => {
        if (r.status() >= 500) server5xx.push(`${r.status()} ${r.url()}`);
      });
      await tPage.addInitScript(({ th, tk }) => {
        localStorage.setItem("shadowlens-theme", th);
        localStorage.setItem("deepaudit_ui_lang", "en");
        sessionStorage.setItem("access_token", tk);
        if (document.documentElement) document.documentElement.setAttribute("data-theme", th);
      }, { th: theme, tk: token });
      for (const sp of SWEEP_PAGES) {
        await tPage.goto(`${BASE}${sp.path}`, { waitUntil: "domcontentloaded" });
        await tPage.waitForTimeout(700);
        const appliedTheme = await tPage.evaluate(() => document.documentElement.getAttribute("data-theme"));
        assert(appliedTheme === theme, `theme did not mount: expected ${theme}, got ${appliedTheme}`);
        const res = await auditDom(tPage);
        if (vp.width === 1440 && sp.tag === "dashboard") {
          await tPage.screenshot({ path: path.join(OUT_DIR, `live_dashboard_${theme}.png`) });
        }
        if (vp.width === 1440 && theme === "daylight" && sp.tag === "settings") {
          await tPage.screenshot({ path: path.join(OUT_DIR, "live_settings_daylight.png") });
        }
        if (res.docOverflow || res.cyberCards > 0 || res.issues.length > 0) {
          layoutIssues.push({ vp: `${vp.width}x${vp.height}`, theme, page: sp.path, ...res });
        }
      }
      await tCtx.close();
    }
  }
} finally {
  if (createdProjectId) {
    try {
      const login = await apiJson("/auth/login", { method: "POST", form: { username: ADMIN_EMAIL, password: ADMIN_PASS } });
      await apiJson(`/projects/${createdProjectId}/permanent`, { method: "DELETE", token: login.json?.access_token });
    } catch {}
  }
  if (seededIds) {
    try { seedAndCleanupDbTasks("cleanup", JSON.stringify(seededIds)); } catch {}
  }
  await browser.close();
}

console.log(`SUMMARY consoleErrors=${consoleErrors.length} pageErrors=${pageErrors.length} server5xx=${server5xx.length} layoutIssues=${layoutIssues.length}`);
if (consoleErrors.length) console.log("CONSOLE_ERRORS:", consoleErrors);
if (pageErrors.length) console.log("PAGE_ERRORS:", pageErrors);
if (server5xx.length) console.log("SERVER_5XX:", server5xx);
if (layoutIssues.length) console.log("LAYOUT_ISSUES:", JSON.stringify(layoutIssues, null, 2));
if (consoleErrors.length || pageErrors.length || server5xx.length || layoutIssues.length) {
  process.exitCode = 1;
} else {
  console.log("FULLSTACK_E2E_ALL_CLEAN");
}
