import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import zhAgent from "@/i18n/locales/zh/agent";
import enAgent from "@/i18n/locales/en/agent";
import { api as databaseApi } from "@/shared/api/database";
import { apiClient } from "@/shared/api/serverClient";
import * as agentTasksApi from "@/shared/api/agentTasks";
import * as obsApi from "@/shared/api/observabilityLab";
import BenchmarkLabPage from "@/pages/BenchmarkLab";
import { StageBaselineView } from "../components/StageBaselineView";
import { StageReportingView } from "../components/StageExecutionViews";
import { FindingsPanel } from "../components/FindingsPanel";
import {
  resolveConfirmationState,
  VerificationPacketCard,
} from "../components/VerificationPacketCard";
import { finding, task } from "./fixtures";

const toastSpies = vi.hoisted(() => ({
  success: vi.fn(),
  error: vi.fn(),
  warning: vi.fn(),
  info: vi.fn(),
}));

vi.mock("sonner", () => ({
  toast: toastSpies,
}));

vi.mock("@/shared/api/observabilityLab", async (importOriginal) => ({
  ...(await importOriginal<typeof obsApi>()),
  getBenchmarkLabRuns: vi.fn(),
  runOfflineBenchmark: vi.fn(),
  getBenchmarkComparison: vi.fn(),
}));

function extractPlaceholders(template: string): string[] {
  const matches = template.match(/\{\{[^}]+\}\}/g) ?? [];
  return [...new Set(matches)].sort();
}

beforeEach(async () => {
  await act(() => i18n.changeLanguage("zh"));
  toastSpies.success.mockClear();
  toastSpies.error.mockClear();
  toastSpies.warning.mockClear();
  toastSpies.info.mockClear();
});

afterEach(async () => {
  cleanup();
  vi.restoreAllMocks();
  await act(() => i18n.changeLanguage("zh"));
});

describe("v14 API helpers", () => {
  it("calls verify-patch, verify-live, distill-rule, security-memory, diff, and triage_reason endpoints with exact paths/params", async () => {
    const postSpy = vi.spyOn(apiClient, "post").mockResolvedValue({ data: { ok: true } });
    const getSpy = vi.spyOn(apiClient, "get").mockResolvedValue({ data: { ok: true } });
    const patchSpy = vi.spyOn(apiClient, "patch").mockResolvedValue({ data: { id: "f-1" } });

    await agentTasksApi.verifyFindingPatch("task/1", "f/1", { run_tests: true });
    expect(postSpy).toHaveBeenCalledWith(
      "/agent-tasks/task%2F1/findings/f%2F1/verify-patch",
      { run_tests: true },
    );

    await agentTasksApi.verifyChainLive("task-1", "chain-9", { mode: "managed_stack" });
    expect(postSpy).toHaveBeenCalledWith(
      "/agent-tasks/task-1/chains/chain-9/verify-live",
      { mode: "managed_stack" },
    );

    await agentTasksApi.distillFindingRule("task-1", "f-1", {
      verdict: "false_positive",
      triage_reason: "server_only_storage",
    });
    expect(postSpy).toHaveBeenCalledWith(
      "/agent-tasks/task-1/findings/f-1/distill-rule",
      { verdict: "false_positive", triage_reason: "server_only_storage" },
    );

    await agentTasksApi.getTaskSecurityMemory("task-1");
    expect(getSpy).toHaveBeenCalledWith(
      "/agent-tasks/task-1/security-memory",
      { signal: undefined },
    );

    await agentTasksApi.getAgentTaskDiff("task-1", "base-0");
    expect(getSpy).toHaveBeenCalledWith(
      "/agent-tasks/task-1/diff",
      { params: { baseline_task_id: "base-0" }, signal: undefined },
    );

    await agentTasksApi.updateAgentFinding("task-1", "f-1", {
      status: "false_positive",
      triage_reason: "dead_code",
      triage_note: "Zero callers across repo",
    });
    expect(patchSpy).toHaveBeenCalledWith("/agent-tasks/task-1/findings/f-1", {
      status: "false_positive",
      triage_reason: "dead_code",
      triage_note: "Zero callers across repo",
    });
  });

  it("passes suite as query parameter for benchmark-lab runs and run-offline", async () => {
    const actualObs = await vi.importActual<typeof obsApi>("@/shared/api/observabilityLab");
    const getSpy = vi.spyOn(apiClient, "get").mockResolvedValue({ data: { runs: [], running: false } });
    const postSpy = vi.spyOn(apiClient, "post").mockResolvedValue({ data: { run_id: "r1" } });

    await actualObs.getBenchmarkLabRuns(undefined, "v14_cve_corpus");
    expect(getSpy).toHaveBeenCalledWith("/benchmark-lab/runs", {
      params: { suite: "v14_cve_corpus" },
      signal: undefined,
    });

    await actualObs.runOfflineBenchmark("v14_cve_corpus");
    expect(postSpy).toHaveBeenCalledWith("/benchmark-lab/run-offline", undefined, {
      params: { suite: "v14_cve_corpus" },
    });

    await actualObs.runOfflineBenchmark();
    expect(postSpy).toHaveBeenCalledWith("/benchmark-lab/run-offline", undefined, undefined);
  });
});

describe("v14 zero-tolerance confirmation state & patch verification", () => {
  it("classifies confirmation state strictly across explicit metadata and pre-v14 fallbacks", () => {
    expect(
      resolveConfirmationState(
        finding({
          severity: "high",
          verification_tier: "tier_c_static",
          finding_metadata: { confirmation_state: "needs_review" },
        }),
      ),
    ).toBe("needs_review");

    expect(
      resolveConfirmationState(
        finding({
          severity: "critical",
          verification_tier: "tier_a_live_verified",
          finding_metadata: { confirmation_state: "confirmed" },
        }),
      ),
    ).toBe("confirmed");

    expect(
      resolveConfirmationState(
        finding({
          severity: "high",
          verification_tier: "tier_b_script",
          verification_status: "confirmed",
          finding_metadata: null,
        }),
      ),
    ).toBe("needs_review");

    expect(
      resolveConfirmationState(
        finding({
          severity: "high",
          critic_verdict: "rejected_fp",
        }),
      ),
    ).toBe("rejected_fp");

    expect(
      resolveConfirmationState(
        finding({
          severity: "medium",
          is_verified: true,
          verification_tier: "tier_c_static",
          verification_status: "confirmed",
          finding_metadata: null,
        }),
      ),
    ).toBe("needs_review");

    for (const tier of [
      "tier_c_static",
      "tier_b_script",
      "unverified",
      "unreproducible",
      "legacy_verified",
    ] as const) {
      expect(
        resolveConfirmationState(
          finding({
            severity: "medium",
            is_verified: true,
            verification_tier: tier,
            verification_status: "confirmed",
            finding_metadata: { confirmation_state: "confirmed" },
          }),
        ),
        tier,
      ).toBe("needs_review");
    }

    expect(
      resolveConfirmationState(
        finding({
          severity: "medium",
          verification_tier: "tier_a_poc",
          verification_status: "confirmed",
          finding_metadata: null,
        }),
      ),
    ).toBe("confirmed");
  });

  it("renders pre-v14 medium tier_c_static is_verified finding as needs_review in FindingsPanel", () => {
    vi.spyOn(agentTasksApi, "getAgentFindingReviews").mockResolvedValue([]);
    const preV14Finding = finding({
      id: "f-pre-v14-tier-c",
      task_id: "7176001c",
      title: "GenTableServiceImpl Path Traversal",
      severity: "medium",
      is_verified: true,
      verification_tier: "tier_c_static",
      verification_status: "confirmed",
      critic_verdict: "accepted",
      finding_metadata: null,
    });

    const { container } = render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <FindingsPanel
          findings={[preV14Finding]}
          legacy={false}
          canTriage={false}
          focusId="f-pre-v14-tier-c"
          refresh={vi.fn()}
          taskId="7176001c"
        />
      </MemoryRouter>,
    );

    const needsReviewBadges = container.querySelectorAll('[data-confirmation-state="needs_review"]');
    expect(needsReviewBadges.length).toBeGreaterThanOrEqual(2);
    for (const badge of needsReviewBadges) {
      expect(badge).toHaveTextContent("待复核 · 静态假设");
    }
    expect(container.querySelector('[data-confirmation-state="confirmed"]')).toBeNull();
    expect(container.textContent).not.toContain("已确证 · 实机验证");
  });

  it("renders confirmation status label, patch status strip, and runs sandbox patch verification", async () => {
    const user = userEvent.setup();
    const onFindingUpdated = vi.fn();
    const targetFinding = finding({
      id: "f-patch-1",
      task_id: "task-v14",
      severity: "high",
      verification_tier: "tier_c_static",
      finding_metadata: {
        confirmation_state: "needs_review",
      },
    });

    const verifySpy = vi.spyOn(agentTasksApi, "verifyFindingPatch").mockResolvedValue({
      finding_id: "f-patch-1",
      patch_status: "patch_verified",
      before_exploit_succeeded: true,
      after_exploit_blocked: true,
      tests_passed: true,
      duration_ms: 640,
      summary_excerpt: "Exploit blocked and unit tests green",
      language: "python",
    });

    render(
      <VerificationPacketCard
        finding={targetFinding}
        taskId="task-v14"
        onFindingUpdated={onFindingUpdated}
      />,
    );

    const statusBadge = document.querySelector('[data-confirmation-state="needs_review"]');
    expect(statusBadge).not.toBeNull();
    expect(statusBadge).toHaveTextContent("待复核 · 静态假设");

    await act(() => i18n.changeLanguage("en"));
    expect(document.querySelector('[data-confirmation-state="needs_review"]')).toHaveTextContent(
      "Needs Review · Static Hypothesis",
    );

    await user.click(screen.getByRole("button", { name: "Verify Patch in Sandbox" }));
    await waitFor(() => expect(verifySpy).toHaveBeenCalledWith("task-v14", "f-patch-1"));

    const patchStrip = document.querySelector('[data-patch-status="patch_verified"]');
    expect(patchStrip).not.toBeNull();
    expect(patchStrip).toHaveTextContent("Patch Verified");
    expect(patchStrip).toHaveTextContent("Exploit blocked and unit tests green");
    expect(patchStrip).toHaveTextContent("640 ms");
    expect(onFindingUpdated).toHaveBeenCalledWith(
      expect.objectContaining({
        finding_metadata: expect.objectContaining({
          patch_verification: expect.objectContaining({ patch_status: "patch_verified" }),
        }),
      }),
    );
  });
});

describe("FindingsPanel — HITL triage reason & private pack distillation", () => {
  it("submits triage_reason with updateAgentFinding and distills rule strictly to packs/private/", async () => {
    const user = userEvent.setup();
    const refresh = vi.fn();
    vi.spyOn(agentTasksApi, "getAgentFindingReviews").mockResolvedValue([]);
    const updateSpy = vi
      .spyOn(agentTasksApi, "updateAgentFinding")
      .mockResolvedValue({ finding_id: "f-hitl-1", status: "false_positive" });
    const distillSpy = vi.spyOn(agentTasksApi, "distillFindingRule").mockResolvedValue({
      rule_id: "fp-server-only-01",
      rule_kind: "defense_suppression",
      relative_path: "packs/private/fp-server-only-01.yml",
      verdict: "false_positive",
      private_pack_isolated: true,
    });

    const item = finding({
      id: "f-hitl-1",
      task_id: "task-v14",
      title: "Session Deserialize Alert",
      severity: "high",
      status: "needs_review",
      verification_tier: "tier_c_static",
      critic_verdict: null,
      finding_metadata: { confirmation_state: "needs_review" },
    });

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <FindingsPanel
          findings={[item]}
          legacy={false}
          canTriage
          focusId="f-hitl-1"
          refresh={refresh}
          taskId="task-v14"
        />
      </MemoryRouter>,
    );

    const reasonSelect = screen.getByLabelText("判定原因");
    await user.selectOptions(reasonSelect, "server_only_storage");
    await user.type(
      screen.getByLabelText("补充说明（可选）"),
      "Only written by AsyncFactory",
    );
    await user.click(screen.getByRole("button", { name: "标为误报" }));

    await waitFor(() =>
      expect(updateSpy).toHaveBeenCalledWith("task-v14", "f-hitl-1", {
        status: "false_positive",
        note: "Only written by AsyncFactory",
        triage_note: "Only written by AsyncFactory",
        triage_reason: "server_only_storage",
      }),
    );

    await user.click(screen.getByRole("button", { name: "蒸馏导出至私有规则包" }));
    await waitFor(() =>
      expect(distillSpy).toHaveBeenCalledWith("task-v14", "f-hitl-1", {
        verdict: "false_positive",
        triage_reason: "server_only_storage",
      }),
    );

    const pathBox = document.querySelector(
      '[data-distilled-rule-path="packs/private/fp-server-only-01.yml"]',
    );
    expect(pathBox).not.toBeNull();
    expect(pathBox).toHaveTextContent("packs/private/fp-server-only-01.yml");
  });
});

describe("StageReportingView — composite chain live verification", () => {
  it("never marks candidate/confirmed static chains as live_verified until verify-live succeeds", async () => {
    const user = userEvent.setup();
    const verifyChainSpy = vi.spyOn(agentTasksApi, "verifyChainLive").mockResolvedValue({
      chain_id: "chain-ssrf-rce",
      verification_status: "live_verified",
      live_verified: true,
      confidence: 0.94,
      live_chain_evidence: "Reproduced SSRF->internal admin pivot on isolated stack",
    });

    const v14Task = task({
      id: "task-v14",
      repo_stats: {
        composed_attack_chains: [
          {
            chain_id: "chain-ssrf-rce",
            title: "SSRF to Internal Admin RCE",
            chain_confidence: "confirmed",
            composite_severity: "critical",
            primitives: ["ssrf", "rce"],
            finding_ids: ["f-1", "f-2"],
            steps: [],
            shared_assets: [],
            unproven_assumptions: [],
            narrative: "Chains SSRF to internal admin endpoint.",
            verification_status: "static_hypothesis",
            live_verified: false,
            confidence: 0.55,
          },
        ],
      },
    });

    render(
      <StageReportingView
        task={v14Task}
        findings={[]}
        legacy={false}
        canTriage={false}
        focusId={null}
        refreshFindings={vi.fn()}
        onSelectFinding={vi.fn()}
      />,
    );

    expect(
      document.querySelector('[data-chain-verification-status="static_hypothesis"]'),
    ).toHaveTextContent("静态假设 · 未实机验证");

    await user.click(screen.getByRole("button", { name: "实机验证组合链" }));
    await waitFor(() => expect(verifyChainSpy).toHaveBeenCalledWith("task-v14", "chain-ssrf-rce"));

    const liveRow = document.querySelector('[data-chain-verification-status="live_verified"]');
    expect(liveRow).not.toBeNull();
    expect(liveRow).toHaveTextContent("实机已验证组合链");
    expect(liveRow).toHaveTextContent("0.94");
    expect(liveRow).toHaveTextContent("Reproduced SSRF->internal admin pivot");
  });
});

describe("StageBaselineView — v14 deterministic intelligence & pre-v14 graceful rendering", () => {
  it("gracefully omits all v14 sections on pre-v14 historical tasks", () => {
    const legacyTask = task({ attack_surface_summary: null, repo_stats: null });
    const { container } = render(
      <StageBaselineView task={legacyTask} signals={[]} slices={[]} />,
    );
    expect(container.querySelector("[data-live-confirmation-gate]")).toBeNull();
    expect(container.querySelector("[data-v14-framework-truth]")).toBeNull();
    expect(container.querySelector("[data-v14-live-authz]")).toBeNull();
    expect(container.querySelector("[data-v14-second-order]")).toBeNull();
    expect(container.querySelector("[data-v14-gadgets]")).toBeNull();
    expect(container.querySelector("[data-v14-fullstack-gaps]")).toBeNull();
  });

  it("renders masked Framework Truth, Live Authz Matrix, 2nd-Order Bridges, Gadgets, and Fullstack Gaps", async () => {
    const user = userEvent.setup();
    const v14Task = task({
      attack_surface_summary: {
        live_confirmation_gate: {
          live_confirmed_count: 1,
          high_critical_needs_review_count: 3,
          live_confirmed_chains_count: 0,
          static_hypothesis_chains_count: 2,
        },
        framework_truth: {
          frameworks: ["spring-boot", "shiro"],
          config_facts: [
            {
              key: "spring.datasource.password",
              value_masked: "****",
              is_secret: true,
              file_path: "application.yml",
              line_start: 12,
              framework: "spring-boot",
            },
          ],
          filter_rules: [
            {
              pattern: "/druid/**",
              expression: "user",
              auth_required: true,
              file_path: "ShiroConfig.java",
              line_start: 44,
              framework: "shiro",
            },
          ],
          anonymous_paths: ["/login"],
          sql_binding_sites: [
            {
              file_path: "UserMapper.xml",
              line_start: 28,
              kind: "interpolation",
              snippet: "ORDER BY ${orderBy}",
            },
          ],
        },
        live_authz_probe: {
          routes_probed: 12,
          mutations_allowed: false,
          findings: [
            {
              method: "GET",
              probed_path: "/api/admin/export",
              verdict: "confirmed_vertical_privesc",
              reason: "Low-privilege user received 200",
              file_path: "AdminController.java",
              line_start: 80,
            },
          ],
          guarded_routes: [
            {
              method: "GET",
              probed_path: "/api/admin/users",
              verdict: "confirmed_guarded",
              reason: "Denied unauth & low-priv",
            },
          ],
          summary: { routes_probed: 12 },
        },
        second_order_bridges: {
          second_order_chains: [
            {
              chain_id: "so-1",
              storage_kind: "sql_table",
              target_name: "sys_job",
              write_site: { file_path: "JobController.java", line_start: 33 },
              read_sink: {
                file_path: "JobInvokeUtil.java",
                line_start: 51,
                sink_kind: "reflection_invoke",
                cwe_id: "CWE-94",
              },
            },
          ],
          server_only_storage_facts: [
            {
              storage_kind: "sql_table",
              target_name: "sys_user_online",
              reason: "Only written by AsyncFactory",
            },
          ],
        },
        gadget_reachability: {
          gadgets: [
            {
              gadget_id: "java:fastjson",
              ecosystem: "maven",
              package: "com.alibaba:fastjson",
              version: "1.2.68",
              classification: "gadget_chain_reachable",
              cwe_id: "CWE-502",
              entrypoint_reachable: true,
              reason: "JSON.parseObject reachable from controller",
            },
          ],
          summary: {
            gadget_chain_reachable: 1,
            sink_without_known_gadget: 0,
            unused_transitive_dep: 2,
          },
        },
        fullstack_gaps: {
          frontend_only_authz_gaps: [
            {
              method: "DELETE",
              backend_path: "/api/users/{id}",
              frontend_file: "src/views/Users.vue",
              severity: "high",
              cwe_id: "CWE-862",
              reason: "v-hasRole guards UI only; backend unguarded",
            },
          ],
          stored_dom_xss_candidates: [
            {
              method: "GET",
              backend_path: "/api/comments",
              frontend_file: "src/views/Comments.vue",
              sink_type: "v-html",
              severity: "high",
              cwe_id: "CWE-79",
            },
          ],
          client_sinks: [],
        },
      },
    });

    render(<StageBaselineView task={v14Task} signals={[]} slices={[]} />);

    expect(document.querySelector("[data-live-confirmation-gate]")).toHaveTextContent(
      "实机确证 1 · 高危待复核 3 · 实机组合链 0 · 静态组合链 2",
    );

    const truthSection = screen.getByRole("region", { name: "框架安全真值表" });
    expect(truthSection).toHaveTextContent("MyBatis ${} 1");
    await user.click(within(truthSection).getByRole("button", { name: /展开明细/ }));
    expect(truthSection).toHaveTextContent("spring.datasource.password");
    expect(truthSection).toHaveTextContent("****");
    expect(truthSection).toHaveTextContent("/druid/**");
    expect(truthSection).toHaveTextContent("ORDER BY ${orderBy}");

    const authzSection = screen.getByRole("region", { name: "实机多角色鉴权矩阵" });
    expect(authzSection).toHaveTextContent("已探测 12");
    expect(authzSection).toHaveTextContent("越权/暴露 1");
    expect(authzSection).toHaveTextContent("已受保护 1");
    expect(authzSection).toHaveTextContent("GET /api/admin/export");

    const soSection = screen.getByRole("region", { name: "二阶存储污点桥" });
    await user.click(within(soSection).getByRole("button", { name: /展开明细/ }));
    expect(soSection).toHaveTextContent("sys_job");
    expect(soSection).toHaveTextContent("sys_user_online");

    const gadgetSection = screen.getByRole("region", { name: "Gadget 可达性矩阵" });
    await user.click(within(gadgetSection).getByRole("button", { name: /展开明细/ }));
    expect(gadgetSection).toHaveTextContent("com.alibaba:fastjson@1.2.68");
    expect(gadgetSection).toHaveTextContent("入口可达");

    const fsSection = screen.getByRole("region", { name: "全栈鉴权与 DOM-XSS 缺口" });
    await user.click(within(fsSection).getByRole("button", { name: /展开明细/ }));
    expect(fsSection).toHaveTextContent("DELETE /api/users/{id}");
    expect(fsSection).toHaveTextContent("v-html");
  });
});

describe("BenchmarkLabPage — v14 4-Stack CVE & Negative-Control Scorecard", () => {
  it("switches to v14_cve_corpus suite, runs benchmark, and displays scorecard and per-stack table", async () => {
    const user = userEvent.setup();
    vi.spyOn(databaseApi, "getProjects").mockResolvedValue([]);
    vi.mocked(obsApi.getBenchmarkComparison).mockResolvedValue({
      groups: [],
      total_tasks_analyzed: 0,
    });

    const v14Run: obsApi.OfflineBenchmarkRun = {
      run_id: "v14-run-1",
      created_at: "2026-12-25T15:00:00Z",
      suite: "v14_cve_corpus",
      status: "passed",
      duration_ms: 520,
      call_chain: {
        total_cases: 0,
        vulnerable_cases: 0,
        negative_controls: 0,
        tp: 0,
        fn: 0,
        tn: 0,
        fp: 0,
        recall: 0,
        precision: 0,
        guard_precision: 0,
        runtime_seconds: 0,
        per_language: {},
        failed_cases: [],
      },
      smoke_checks: [],
      v14_corpus: {
        total_true_positives: 12,
        total_negative_controls: 8,
        total_truth_probes: 4,
        tp: 12,
        fn: 0,
        tn: 8,
        fp: 0,
        precision: 1.0,
        recall: 1.0,
        f1: 1.0,
        high_crit_recall: 1.0,
        negative_control_fp_rate: 0.0,
        truth_conflict_catch_rate: 1.0,
        second_order_recall: 1.0,
        business_logic_recall: 0.92,
        gadget_recall: 1.0,
        fullstack_gap_recall: 0.88,
        per_stack: {
          java_spring_shiro: { tp: 3, fn: 0, tn: 2, fp: 0, precision: 1, recall: 1, f1: 1 },
          python_fastapi_sqla: { tp: 3, fn: 0, tn: 2, fp: 0, precision: 1, recall: 1, f1: 1 },
          go_gin_gorm: { tp: 3, fn: 0, tn: 2, fp: 0, precision: 1, recall: 1, f1: 1 },
          node_express_vue: { tp: 3, fn: 0, tn: 2, fp: 0, precision: 1, recall: 1, f1: 1 },
        },
        duration_ms: 520,
      },
      summary: {
        passed_checks: 24,
        total_checks: 24,
        smoke_passed: 4,
        smoke_total: 4,
        all_passed: true,
      },
    };

    vi.mocked(obsApi.getBenchmarkLabRuns).mockResolvedValue({ runs: [], running: false });
    vi.mocked(obsApi.runOfflineBenchmark).mockResolvedValue(v14Run);

    render(<BenchmarkLabPage />);

    await user.click(screen.getByRole("button", { name: "v14 四栈 CVE 与负对照基准" }));
    await waitFor(() =>
      expect(obsApi.getBenchmarkLabRuns).toHaveBeenCalledWith(undefined, "v14_cve_corpus"),
    );

    await user.click(screen.getByRole("button", { name: "运行 v14 四栈 CVE 基准" }));
    await waitFor(() =>
      expect(obsApi.runOfflineBenchmark).toHaveBeenCalledWith("v14_cve_corpus"),
    );

    const scorecard = await waitFor(() => {
      const el = document.querySelector("[data-v14-scorecard]");
      expect(el).not.toBeNull();
      return el as HTMLElement;
    });
    expect(scorecard).toHaveTextContent("92.0%");
    expect(scorecard).toHaveTextContent("88.0%");
    expect(scorecard).toHaveTextContent("0.0%");
    expect(within(scorecard).getByText("java_spring_shiro")).toBeVisible();
    expect(within(scorecard).getByText("python_fastapi_sqla")).toBeVisible();
    expect(within(scorecard).getByText("go_gin_gorm")).toBeVisible();
    expect(within(scorecard).getByText("node_express_vue")).toBeVisible();
  });
});

describe("Wave 14D ZH/EN i18n parity", () => {
  it("keeps exact key and placeholder parity in agent locale", () => {
    const zh = zhAgent as Record<string, string>;
    const en = enAgent as Record<string, string>;
    expect(Object.keys(en).sort()).toEqual(Object.keys(zh).sort());
    for (const key of Object.keys(zh)) {
      expect(extractPlaceholders(en[key]), key).toEqual(extractPlaceholders(zh[key]));
    }
  });
});
