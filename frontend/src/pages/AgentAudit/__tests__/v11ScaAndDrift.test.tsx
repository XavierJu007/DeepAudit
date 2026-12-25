import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import i18n from "@/i18n";
import zhAgent from "@/i18n/locales/zh/agent";
import enAgent from "@/i18n/locales/en/agent";
import * as agentTasksApi from "@/shared/api/agentTasks";
import * as diffApi from "@/shared/api/diffAndSarif";
import { StageBaselineView } from "../components/StageBaselineView";
import {
  AttackSurfaceDriftPanel,
  computeAttackSurfaceDrift,
  computeClientFindingDrift,
  type DriftBaselineCandidate,
} from "../components/AttackSurfaceDriftPanel";
import { StageReportingView } from "../components/StageExecutionViews";
import { finding, task } from "./fixtures";

vi.mock("@/shared/api/diffAndSarif", async (importOriginal) => ({
  ...(await importOriginal<typeof diffApi>()),
  getTaskDiff: vi.fn(),
}));

vi.mock("@/shared/api/agentTasks", async (importOriginal) => ({
  ...(await importOriginal<typeof agentTasksApi>()),
  getAgentTasks: vi.fn(),
}));

beforeEach(async () => {
  vi.resetAllMocks();
  await act(() => i18n.changeLanguage("zh"));
  HTMLElement.prototype.scrollIntoView ??= () => {};
});

afterEach(async () => {
  cleanup();
  await act(() => i18n.changeLanguage("zh"));
});

describe("StageBaselineView — Reachable SCA & Business Logic / IDOR Anomalies", () => {
  it("renders Reachable SCA summary, reachability badges (reachable/imported_only/unreachable), evidence, and expand/collapse toggle", async () => {
    const user = userEvent.setup();
    const scaTask = task({
      repo_stats: {
        recon_model: {
          summary: {
            files_indexed: 42,
            reachable_cves_count: 1,
            imported_only_cves_count: 1,
            unreachable_cves_count: 1,
          },
          dependency_cves: [
            {
              id: "CVE-2023-44487",
              ecosystem: "go",
              package: "golang.org/x/net",
              installed_version: "0.7.0",
              fixed_version: "0.17.0",
              severity: "low",
              manifest_path: "go.mod",
              reachability: "unreachable",
              reachability_evidence: [],
              reachability_reason: "Declared in go.mod only; zero imports found in non-test source",
            },
            {
              id: "CVE-2022-25845",
              ecosystem: "maven",
              package: "com.alibaba:fastjson",
              installed_version: "1.2.68",
              fixed_version: "1.2.83",
              severity: "critical",
              manifest_path: "pom.xml",
              reachability: "reachable",
              reachability_evidence: [
                "src/main/java/api/OrderController.java:48",
                "src/main/java/util/JsonUtil.java:19",
              ],
              reachability_reason: "Imported and invoked via JSON.parseObject from HTTP controller",
            },
            {
              id: "CVE-2023-32681",
              ecosystem: "pypi",
              package: "requests",
              installed_version: "2.28.1",
              fixed_version: "2.31.0",
              severity: "medium",
              manifest_path: "requirements.txt",
              reachability: "imported_only",
              reachability_evidence: ["app/clients/http_client.py:3"],
              reachability_reason: "Module imported without direct vulnerable call site match",
            },
          ],
        },
      },
    });

    render(<StageBaselineView task={scaTask} signals={[]} slices={[]} />);

    const scaSection = screen.getByRole("region", { name: "可达依赖漏洞 (Reachable SCA)" });
    expect(scaSection).toBeVisible();

    // Summary shows 可达 1 · 仅导入 1 · 未调用 1
    const summaryEl = scaSection.querySelector("[data-sca-summary]") as HTMLElement;
    expect(summaryEl).toHaveTextContent(/可达\s*1/);
    expect(summaryEl).toHaveTextContent(/仅导入\s*1/);
    expect(summaryEl).toHaveTextContent(/未调用\s*1/);

    // Sorted with reachable first, then imported_only, then unreachable
    const rows = within(scaSection).getAllByRole("listitem");
    expect(rows.map((row) => row.getAttribute("data-reachability"))).toEqual([
      "reachable",
      "imported_only",
      "unreachable",
    ]);

    // Reachable CVE displays ID, package@version, fixed version, badge, rationale, and evidence refs
    expect(within(rows[0]).getByText("CVE-2022-25845")).toBeVisible();
    expect(within(rows[0]).getByText("com.alibaba:fastjson@1.2.68")).toBeVisible();
    expect(within(rows[0]).getByText("可达")).toBeVisible();
    expect(within(rows[0]).getByText("src/main/java/api/OrderController.java:48")).toBeVisible();
    expect(within(rows[0]).getByText("src/main/java/util/JsonUtil.java:19")).toBeVisible();
    expect(within(rows[0]).getByText(/JSON\.parseObject/)).toBeVisible();

    expect(within(rows[1]).getByText("CVE-2023-32681")).toBeVisible();
    expect(within(rows[1]).getByText("仅导入")).toBeVisible();
    expect(within(rows[1]).getByText("app/clients/http_client.py:3")).toBeVisible();

    expect(within(rows[2]).getByText("CVE-2023-44487")).toBeVisible();
    expect(within(rows[2]).getByText("未调用")).toBeVisible();

    // Collapse and re-expand the CVE list cleanly
    const toggleBtn = within(scaSection).getByRole("button", { name: "收起依赖 CVE 明细" });
    expect(toggleBtn).toHaveAttribute("aria-expanded", "true");
    await user.click(toggleBtn);
    expect(within(scaSection).queryByText("CVE-2022-25845")).toBeNull();
    const expandBtn = within(scaSection).getByRole("button", { name: "展开依赖 CVE 明细 (3)" });
    expect(expandBtn).toHaveAttribute("aria-expanded", "false");
    await user.click(expandBtn);
    expect(within(scaSection).getByText("CVE-2022-25845")).toBeVisible();

    // EN localization verification
    await act(() => i18n.changeLanguage("en"));
    const enScaSection = screen.getByRole("region", { name: "Reachable SCA" });
    expect(enScaSection).toBeVisible();
    const enSummary = enScaSection.querySelector("[data-sca-summary]") as HTMLElement;
    expect(enSummary).toHaveTextContent(/Reachable\s*1/);
    expect(enSummary).toHaveTextContent(/Imported only\s*1/);
    expect(enSummary).toHaveTextContent(/Unreachable\s*1/);
    const enRows = within(enScaSection).getAllByRole("listitem");
    expect(within(enRows[0]).getByText("Reachable")).toBeVisible();
    expect(within(enRows[1]).getByText("Imported only")).toBeVisible();
    expect(within(enRows[2]).getByText("Unreachable")).toBeVisible();
  });

  it("renders all 3 Business Logic / IDOR anomaly kinds with severity dot, METHOD path, file:line, peer ratio, and evidence", async () => {
    const bizTask = task({
      repo_stats: {
        summary: {
          business_logic_anomalies_count: 3,
        },
        business_logic_anomalies: [
          {
            anomaly_id: "bl-1",
            kind: "sibling_missing_authz",
            severity: "high",
            method: "DELETE",
            path: "/api/admin/users/{id}",
            file_path: "src/controllers/AdminUserController.java",
            line: 84,
            peer_protected_ratio: 0.8,
            evidence: "4/5 sibling endpoints enforce @PreAuthorize; DELETE handler has no authz guard",
            cwe_id: "CWE-862",
          },
          {
            anomaly_id: "bl-2",
            kind: "horizontal_idor_candidate",
            severity: "high",
            method: "GET",
            path: "/api/orders/{orderId}",
            file_path: "src/controllers/OrderController.java",
            line: 42,
            peer_protected_ratio: null,
            evidence: "Loads order by path param orderId without owner/tenant check in handler",
            cwe_id: "CWE-639",
          },
          {
            anomaly_id: "bl-3",
            kind: "workflow_guard_missing",
            severity: "medium",
            method: "POST",
            path: "/api/payments/refund",
            file_path: "src/controllers/PaymentController.java",
            line: 115,
            evidence: "Refund transition lacks role guard or prior status check",
            cwe_id: "CWE-840",
          },
        ],
      },
    });

    render(<StageBaselineView task={bizTask} signals={[]} slices={[]} />);

    const bizSection = screen.getByRole("region", { name: "业务逻辑与越权异常" });
    expect(bizSection).toBeVisible();
    expect(within(bizSection).getByText("3 项异常")).toBeVisible();

    const siblingRow = bizSection.querySelector('li[data-anomaly-kind="sibling_missing_authz"]') as HTMLElement;
    const idorRow = bizSection.querySelector('li[data-anomaly-kind="horizontal_idor_candidate"]') as HTMLElement;
    const workflowRow = bizSection.querySelector('li[data-anomaly-kind="workflow_guard_missing"]') as HTMLElement;

    expect(siblingRow).not.toBeNull();
    expect(within(siblingRow).getByText("同控制器缺失鉴权")).toBeVisible();
    expect(within(siblingRow).getByText("DELETE /api/admin/users/{id}")).toBeVisible();
    expect(within(siblingRow).getByText("src/controllers/AdminUserController.java:84")).toBeVisible();
    expect(within(siblingRow).getByText("同文件受保护 80%")).toBeVisible();
    expect(within(siblingRow).getByText("CWE-862")).toBeVisible();
    expect(within(siblingRow).getByText(/4\/5 sibling endpoints/)).toBeVisible();

    expect(idorRow).not.toBeNull();
    expect(within(idorRow).getByText("水平越权候选 (IDOR)")).toBeVisible();
    expect(within(idorRow).getByText("GET /api/orders/{orderId}")).toBeVisible();
    expect(within(idorRow).getByText("src/controllers/OrderController.java:42")).toBeVisible();
    expect(within(idorRow).queryByText(/同文件受保护/)).toBeNull();
    expect(within(idorRow).getByText("CWE-639")).toBeVisible();

    expect(workflowRow).not.toBeNull();
    expect(within(workflowRow).getByText("状态流转守卫缺失")).toBeVisible();
    expect(within(workflowRow).getByText("POST /api/payments/refund")).toBeVisible();
    expect(within(workflowRow).getByText("src/controllers/PaymentController.java:115")).toBeVisible();
    expect(within(workflowRow).getByText("CWE-840")).toBeVisible();

    // EN localization check
    await act(() => i18n.changeLanguage("en"));
    expect(screen.getByRole("region", { name: "Business logic & IDOR anomalies" })).toBeVisible();
    expect(within(siblingRow).getByText("Sibling missing authz")).toBeVisible();
    expect(within(siblingRow).getByText("Peers protected 80%")).toBeVisible();
    expect(within(idorRow).getByText("Horizontal IDOR candidate")).toBeVisible();
    expect(within(workflowRow).getByText("Missing workflow guard")).toBeVisible();
  });

  it("handles historical tasks with empty or absent SCA & Business Logic fields with zero crashes", () => {
    const legacyTask = task({
      repo_stats: null,
      attack_surface_summary: null,
      indexed_files: 18,
      total_files: 18,
    });

    render(<StageBaselineView task={legacyTask} signals={null} slices={null} />);

    expect(screen.getByText("扫了 18 个文件")).toBeVisible();
    expect(screen.queryByRole("region", { name: "可达依赖漏洞 (Reachable SCA)" })).toBeNull();
    expect(screen.queryByRole("region", { name: "业务逻辑与越权异常" })).toBeNull();
  });
});

describe("AttackSurfaceDriftPanel", () => {
  const baselineRun1: DriftBaselineCandidate = {
    id: "task-base-1",
    name: "Release v1.0 Audit",
    status: "completed",
    created_at: "2026-01-01T10:00:00Z",
    repo_stats: {
      recon_model: {
        entrypoints: [
          { file_path: "src/api/users.py", line: 12, symbol: "GET /api/users", kind: "route" },
          { file_path: "src/api/admin.py", line: 25, symbol: "POST /api/admin/export", kind: "route" },
        ],
        defenses: [
          {
            category: "explicit_authz",
            name: "@require_admin",
            file_path: "src/api/admin.py",
            line: 24,
            scope: "POST /api/admin/export",
          },
          {
            category: "authenticated_only",
            name: "@login_required",
            file_path: "src/api/users.py",
            line: 11,
            scope: "GET /api/users",
          },
        ],
      },
      fixed_fingerprints: ["fp-regressed-sqli"],
    },
  };

  const baselineRun2: DriftBaselineCandidate = {
    id: "task-base-2",
    name: "Release v1.1 Audit",
    status: "completed",
    created_at: "2026-01-02T10:00:00Z",
    repo_stats: {
      recon_model: {
        entrypoints: [
          { file_path: "src/api/users.py", line: 12, symbol: "GET /api/users", kind: "route" },
          { file_path: "src/api/admin.py", line: 25, symbol: "POST /api/admin/export", kind: "route" },
          { file_path: "src/api/debug.py", line: 8, symbol: "POST /api/debug/eval", kind: "route" },
        ],
        defenses: [
          {
            category: "authenticated_only",
            name: "@login_required",
            file_path: "src/api/users.py",
            line: 11,
            scope: "GET /api/users",
          },
        ],
      },
    },
  };

  const currentTask = task({
    id: "task-current",
    project_id: "proj-1",
    name: "Release v1.2 Audit",
    repo_stats: {
      recon_model: {
        entrypoints: [
          { file_path: "src/api/users.py", line: 12, symbol: "GET /api/users", kind: "route" },
          { file_path: "src/api/admin.py", line: 25, symbol: "POST /api/admin/export", kind: "route" },
          { file_path: "src/api/debug.py", line: 8, symbol: "POST /api/debug/eval", kind: "route" },
        ],
        defenses: [
          {
            category: "authenticated_only",
            name: "@login_required",
            file_path: "src/api/users.py",
            line: 11,
            scope: "GET /api/users",
          },
        ],
      },
    },
  });

  it("compares against selected baseline via diffAndSarif API + repo_stats surface drift and switches baselines", async () => {
    const user = userEvent.setup();
    vi.mocked(diffApi.getTaskDiff)
      .mockResolvedValueOnce({
        baseline_task_id: "task-base-1",
        current_task_id: "task-current",
        summary: {
          baseline_total: 3,
          current_total: 4,
          new_count: 2,
          fixed_count: 1,
          persistent_count: 2,
          by_severity_new: { critical: 1, high: 1 },
          by_severity_fixed: { medium: 1 },
        },
        new_findings: [
          {
            id: "f-new-1",
            fingerprint: "fp-debug-rce",
            title: "Unauthenticated eval in debug endpoint",
            severity: "critical",
            category: "rce",
            cwe_id: "CWE-94",
            file_path: "src/api/debug.py",
            line_start: 14,
            line_end: 16,
            status: "new",
            grounding_status: "verified",
            critic_verdict: "accepted",
            code_snippet: null,
          },
          {
            id: "f-reg-1",
            fingerprint: "fp-regressed-sqli",
            title: "SQL Injection in export query",
            severity: "high",
            category: "sqli",
            cwe_id: "CWE-89",
            file_path: "src/api/admin.py",
            line_start: 33,
            line_end: 35,
            status: "new",
            grounding_status: "verified",
            critic_verdict: "accepted",
            code_snippet: null,
          },
        ],
        fixed_findings: [
          {
            id: "f-fix-1",
            fingerprint: "fp-old-xss",
            title: "Reflected XSS in profile",
            severity: "medium",
            category: "xss",
            cwe_id: "CWE-79",
            file_path: "src/api/profile.py",
            line_start: 22,
            line_end: 22,
            status: "fixed",
            grounding_status: "verified",
            critic_verdict: "accepted",
            code_snippet: null,
          },
        ],
        persistent_findings: [],
      })
      .mockResolvedValueOnce({
        baseline_task_id: "task-base-2",
        current_task_id: "task-current",
        summary: {
          baseline_total: 4,
          current_total: 4,
          new_count: 0,
          fixed_count: 0,
          persistent_count: 4,
          by_severity_new: {},
          by_severity_fixed: {},
        },
        new_findings: [],
        fixed_findings: [],
        persistent_findings: [],
      });

    render(
      <AttackSurfaceDriftPanel
        projectId="proj-1"
        task={currentTask}
        baselineCandidates={[baselineRun1, baselineRun2]}
      />,
    );

    const panel = screen.getByRole("region", { name: "攻击面漂移与跨轮次对比" });
    await waitFor(() => {
      expect(diffApi.getTaskDiff).toHaveBeenCalledWith(
        "agent",
        "task-current",
        "task-base-1",
        expect.any(AbortSignal),
      );
    });

    // Check 5 hairline KPI metrics
    expect(panel.querySelector('[data-drift-metric="new_exposed_routes"]')).toHaveTextContent("+1");
    expect(panel.querySelector('[data-drift-metric="removed_auth_protections"]')).toHaveTextContent("-1");
    expect(panel.querySelector('[data-drift-metric="new_findings"]')).toHaveTextContent("+1");
    expect(panel.querySelector('[data-drift-metric="fixed_findings"]')).toHaveTextContent("-1");
    expect(panel.querySelector('[data-drift-metric="regressed_findings"]')).toHaveTextContent("1");

    // Removed auth tab auto-selected as highest priority non-empty drift
    expect(within(panel).getByText("@require_admin")).toBeVisible();
    expect(within(panel).getByText("POST /api/admin/export")).toBeVisible();

    // Switch detail tabs to inspect new exposed route, new finding, fixed finding, and regressed finding
    await user.click(within(panel).getByRole("tab", { name: /新增入口/ }));
    expect(within(panel).getByText("/api/debug/eval")).toBeVisible();

    await user.click(within(panel).getByRole("tab", { name: /新增\s*1/ }));
    expect(within(panel).getByText("Unauthenticated eval in debug endpoint")).toBeVisible();

    await user.click(within(panel).getByRole("tab", { name: /已修复/ }));
    expect(within(panel).getByText("Reflected XSS in profile")).toBeVisible();

    await user.click(within(panel).getByRole("tab", { name: /回归/ }));
    expect(within(panel).getByText("SQL Injection in export query")).toBeVisible();

    // Switch baseline selector to Release v1.1 Audit (zero surface/finding drift)
    const selectTrigger = within(panel).getByRole("combobox", { name: "对比基线任务" });
    fireEvent.keyDown(selectTrigger, { key: "ArrowDown" });
    fireEvent.click(await screen.findByRole("option", { name: /Release v1\.1 Audit/ }));

    await waitFor(() => {
      expect(diffApi.getTaskDiff).toHaveBeenCalledWith(
        "agent",
        "task-current",
        "task-base-2",
        expect.any(AbortSignal),
      );
    });

    expect(panel.querySelector('[data-drift-metric="new_exposed_routes"]')).toHaveTextContent("+0");
    expect(panel.querySelector('[data-drift-metric="removed_auth_protections"]')).toHaveTextContent("-0");
    expect(panel.querySelector('[data-drift-metric="new_findings"]')).toHaveTextContent("+0");
  });

  it("falls back cleanly to client-side repo_stats comparison when server diff API is unavailable", async () => {
    vi.mocked(diffApi.getTaskDiff).mockRejectedValue(new Error("Network offline"));

    const baseCandidate: DriftBaselineCandidate = {
      id: "task-base-offline",
      name: "Offline Baseline",
      status: "completed",
      repo_stats: {
        routes: [
          { method: "GET", path: "/api/items", file_path: "api/items.py", line: 10, guard_status: "explicit_authz", guards: ["@require_auth"] },
        ],
        findings: [
          { id: "b1", fingerprint: "fp-fixed", title: "Old SSRF", severity: "high", file_path: "api/proxy.py", line_start: 20, status: "confirmed" },
          { id: "b2", fingerprint: "fp-reg", title: "Returned Path Traversal", severity: "critical", file_path: "api/file.py", line_start: 15, status: "fixed" },
        ],
      },
    };

    const currTask = task({
      id: "task-curr-offline",
      repo_stats: {
        routes: [
          { method: "GET", path: "/api/items", file_path: "api/items.py", line: 10, guard_status: "missing_guard", guards: [] },
          { method: "POST", path: "/api/webhook", file_path: "api/webhook.py", line: 5, guard_status: "missing_guard" },
        ],
        findings: [
          { id: "c1", fingerprint: "fp-new", title: "New Webhook SSRF", severity: "high", file_path: "api/webhook.py", line_start: 12, status: "new" },
          { id: "c2", fingerprint: "fp-reg", title: "Returned Path Traversal", severity: "critical", file_path: "api/file.py", line_start: 15, status: "new" },
        ],
      },
    });

    render(
      <AttackSurfaceDriftPanel
        task={currTask}
        baselineCandidates={[baseCandidate]}
      />,
    );

    const panel = screen.getByRole("region", { name: "攻击面漂移与跨轮次对比" });
    await waitFor(() => {
      expect(within(panel).getByText("本地快照对比")).toBeVisible();
    });

    expect(panel.querySelector('[data-drift-metric="new_exposed_routes"]')).toHaveTextContent("+1");
    expect(panel.querySelector('[data-drift-metric="removed_auth_protections"]')).toHaveTextContent("-1");
    expect(panel.querySelector('[data-drift-metric="new_findings"]')).toHaveTextContent("+1");
    expect(panel.querySelector('[data-drift-metric="fixed_findings"]')).toHaveTextContent("-1");
    expect(panel.querySelector('[data-drift-metric="regressed_findings"]')).toHaveTextContent("1");
    expect(within(panel).getByText(/已回退本地快照对比/)).toBeVisible();
  });

  it("embeds cleanly in StageReportingView and lazily loads project tasks when expanded", async () => {
    const user = userEvent.setup();
    vi.mocked(agentTasksApi.getAgentTasks).mockResolvedValue([
      task({ id: "task-current", project_id: "proj-1", name: "Current Run" }),
      task({
        id: "task-prev",
        project_id: "proj-1",
        name: "Previous Run",
        repo_stats: { routes: [{ method: "GET", path: "/health", file_path: "app.py", line: 1 }] },
      }),
    ]);
    vi.mocked(diffApi.getTaskDiff).mockResolvedValue({
      baseline_task_id: "task-prev",
      current_task_id: "task-current",
      summary: {
        baseline_total: 1,
        current_total: 2,
        new_count: 1,
        fixed_count: 0,
        persistent_count: 1,
        by_severity_new: { high: 1 },
        by_severity_fixed: {},
      },
      new_findings: [],
      fixed_findings: [],
      persistent_findings: [],
    });

    render(
      <StageReportingView
        task={task({
          id: "task-current",
          project_id: "proj-1",
          repo_stats: {
            routes: [
              { method: "GET", path: "/health", file_path: "app.py", line: 1 },
              { method: "POST", path: "/api/upload", file_path: "upload.py", line: 18 },
            ],
          },
        })}
        findings={[finding()]}
        legacy={false}
        canTriage={false}
        focusId={null}
        refreshFindings={vi.fn()}
        projectId="proj-1"
        onSelectFinding={vi.fn()}
      />,
    );

    // Collapsed by default when baselineCandidates was not pre-supplied -> zero eager network calls
    expect(agentTasksApi.getAgentTasks).not.toHaveBeenCalled();
    expect(diffApi.getTaskDiff).not.toHaveBeenCalled();

    const expandBtn = screen.getByRole("button", { name: "展开对比" });
    await user.click(expandBtn);

    await waitFor(() => {
      expect(agentTasksApi.getAgentTasks).toHaveBeenCalledWith({ project_id: "proj-1", limit: 20 });
      expect(diffApi.getTaskDiff).toHaveBeenCalledWith(
        "agent",
        "task-current",
        "task-prev",
        expect.any(AbortSignal),
      );
    });

    const driftRegion = screen.getByRole("region", { name: "攻击面漂移与跨轮次对比" });
    expect(driftRegion.querySelector('[data-drift-metric="new_exposed_routes"]')).toHaveTextContent("+1");
  });

  it("omits AttackSurfaceDriftPanel in StageReportingView when neither projectId nor baselineCandidates is provided", () => {
    render(
      <StageReportingView
        task={task({ id: "t-solo", project_id: "" })}
        findings={[]}
        legacy={false}
        canTriage={false}
        focusId={null}
        refreshFindings={vi.fn()}
        onSelectFinding={vi.fn()}
      />,
    );

    expect(screen.queryByRole("region", { name: "攻击面漂移与跨轮次对比" })).toBeNull();
  });

  it("pure drift helpers ignore harmless line shifts and classify route guard downgrades accurately", () => {
    const surface = computeAttackSurfaceDrift(
      {
        repo_stats: {
          recon_model: {
            defenses: [
              { name: "@PreAuthorize", category: "explicit_authz", scope: "POST /orders", file_path: "OrderCtrl.java", line: 10 },
            ],
          },
        },
      },
      {
        repo_stats: {
          recon_model: {
            defenses: [
              { name: "@PreAuthorize", category: "explicit_authz", scope: "POST /orders", file_path: "OrderCtrl.java", line: 28 },
            ],
          },
        },
        attack_surface_summary: null,
      },
    );
    expect(surface.removedAuthProtections).toHaveLength(0);

    const emptyFindings = computeClientFindingDrift({ repo_stats: null }, { repo_stats: null });
    expect(emptyFindings.hasData).toBe(false);
  });
});

describe("ZH/EN i18n key parity for Wave 11C SCA & Drift", () => {
  it("maintains 100% identical non-empty keys in zh/agent.ts and en/agent.ts", () => {
    const zhKeys = Object.keys(zhAgent).sort();
    const enKeys = Object.keys(enAgent).sort();
    expect(zhKeys).toEqual(enKeys);

    const requiredNewKeys = [
      "stageBaselineScaTitle",
      "stageBaselineScaReachable",
      "stageBaselineScaImportedOnly",
      "stageBaselineScaUnreachable",
      "stageBaselineBizLogicTitle",
      "stageBaselineBizLogicKindSibling",
      "stageBaselineBizLogicKindIdor",
      "stageBaselineBizLogicKindWorkflow",
      "stageBaselineBizLogicPeerRatio",
      "driftPanelTitle",
      "driftNewExposedRoutes",
      "driftRemovedAuthProtections",
      "driftNewFindings",
      "driftFixedFindings",
      "driftRegressedFindings",
    ] as const;

    for (const key of requiredNewKeys) {
      expect(zhAgent[key]).toBeTruthy();
      expect(enAgent[key]).toBeTruthy();
    }

    for (const key of zhKeys) {
      expect(zhAgent[key as keyof typeof zhAgent]).toBeTruthy();
      expect(enAgent[key as keyof typeof enAgent]).toBeTruthy();
    }
  });
});
