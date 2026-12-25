import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import enAgent from "@/i18n/locales/en/agent";
import zhAgent from "@/i18n/locales/zh/agent";
import enCommon from "@/i18n/locales/en/common";
import zhCommon from "@/i18n/locales/zh/common";
import enSystem from "@/i18n/locales/en/system";
import zhSystem from "@/i18n/locales/zh/system";
import * as agentTasksApi from "@/shared/api/agentTasks";
import * as obsApi from "@/shared/api/observabilityLab";
import { systemHealthApi, type RuntimeHealthReport } from "@/shared/api/systemHealth";
import { api } from "@/shared/config/database";
import { apiClient } from "@/shared/api/serverClient";
import CreateAgentTaskDialog from "@/components/agent/CreateAgentTaskDialog";
import { EngineDoctorPanel } from "@/components/system/EngineDoctorPanel";
import { finding, task } from "./fixtures";
import { collapseRepeatedTreeNodes, findingGroup, tierLabel } from "../workbench";
import {
  hasFrameworkCaveat,
  isLiveBlindVerifiedFinding,
  isReportIncompleteFinding,
  isSandboxExecutedFinding,
  isStaticVerificationTemplate,
  isUnreproducibleFinding,
  VerificationPacketCard,
} from "../components/VerificationPacketCard";
import { StageVerificationView } from "../components/StageExecutionViews";

const authState = {
  isAdmin: false,
  user: { id: "user-1", role: "member" },
};

vi.mock("@/shared/context/AuthContext", () => ({
  useAuth: () => authState,
}));

const toastSpies = vi.hoisted(() => ({
  success: vi.fn(),
  error: vi.fn(),
  info: vi.fn(),
}));

vi.mock("sonner", () => ({
  toast: toastSpies,
}));

vi.mock("@/shared/api/observabilityLab", async (importOriginal) => ({
  ...(await importOriginal<typeof obsApi>()),
  cleanupManagedSandboxes: vi.fn(),
}));

function extractPlaceholders(template: string): string[] {
  const matches = template.match(/\{\{[^}]+\}\}/g) ?? [];
  return [...new Set(matches)].sort();
}

function makeHealthReport(overrides: Partial<RuntimeHealthReport> = {}): RuntimeHealthReport {
  return {
    checked_at: "2026-12-25T10:00:00Z",
    overall_status: "READY",
    docker: {
      available: true,
      status: "READY",
      server_version: "27.4.0",
      os_type: "linux",
      architecture: "arm64",
      mem_total_bytes: 16 * 1024 * 1024 * 1024,
      cpus: 8,
      error: null,
      managed_containers: 2,
      managed_volumes: 1,
      managed_networks: 3,
    },
    managed_containers: 2,
    managed_volumes: 1,
    managed_networks: 3,
    sandbox_profiles: [],
    cli_tools: [],
    extension_pack: { loaded: false, enabled: false, pack_id: null, version: null },
    analysis_cache: {
      root_configured: true,
      total_entries: 0,
      ready_entries: 0,
      corrupt_entries: 0,
      total_bytes: 0,
      ttl_days: 30,
      by_engine: {},
    },
    recommendations: [],
    ...overrides,
  };
}

beforeEach(async () => {
  await act(() => i18n.changeLanguage("zh"));
  authState.isAdmin = false;
  authState.user = { id: "user-1", role: "member" };
  toastSpies.success.mockClear();
  toastSpies.error.mockClear();
  toastSpies.info.mockClear();
});

afterEach(async () => {
  cleanup();
  vi.restoreAllMocks();
  await act(() => i18n.changeLanguage("zh"));
});

describe("v13 honest verification tiers & findingGroup", () => {
  it("renders honest bilingual tier labels for live verified, unreproducible, and isolated script tiers", async () => {
    await act(() => i18n.changeLanguage("zh"));
    expect(tierLabel("tier_a_live_verified")).toContain("实弹盲测已复现");
    expect(tierLabel("unreproducible")).toBe("盲测无法复现");
    expect(tierLabel("tier_b_script")).toContain("隔离脚本校验（未过全栈框架）");
    expect(tierLabel("tier_b_script")).toContain("Tier B");

    await act(() => i18n.changeLanguage("en"));
    expect(tierLabel("tier_a_live_verified")).toContain("Live Blind Verified");
    expect(tierLabel("unreproducible")).toBe("Unreproducible");
    expect(tierLabel("tier_b_script")).toContain("Isolated Script (Unverified Framework)");
    expect(tierLabel("tier_b_script")).toContain("Tier B");
  });

  it("maps tier_a_live_verified to confirmed when Critic accepts, and ALWAYS maps unreproducible/unverified/report_incomplete to review", () => {
    for (const tier of ["tier_a_live_verified", "tier_a_poc", "tier_b_script", "tier_c_static"] as const) {
      expect(findingGroup(finding({ verification_tier: tier, critic_verdict: "accepted" }), false)).toBe("confirmed");
      expect(findingGroup(finding({ verification_tier: tier, critic_verdict: "downgraded" }), false)).toBe("confirmed");
      expect(findingGroup(finding({ verification_tier: tier, critic_verdict: null }), false)).toBe("review");
      expect(findingGroup(finding({ verification_tier: tier, critic_verdict: "rejected_fp" }), false)).toBe("rejected");
    }

    for (const tier of ["unreproducible", "unverified"] as const) {
      expect(
        findingGroup(finding({ verification_tier: tier, critic_verdict: "accepted", is_verified: true }), false),
      ).toBe("review");
      expect(
        findingGroup(finding({ verification_tier: tier, critic_verdict: "downgraded", is_verified: true }), false),
      ).toBe("review");
      expect(
        findingGroup(finding({ verification_tier: tier, critic_verdict: null, is_verified: false }), false),
      ).toBe("review");
    }

    expect(
      findingGroup(
        finding({
          verification_tier: "tier_b_script",
          verification_status: "report_incomplete",
          critic_verdict: "accepted",
          is_verified: false,
        }),
        false,
      ),
    ).toBe("review");
  });

  it("evaluates verification classification helpers consistently across live, caveat, unreproducible, and report_incomplete states", () => {
    const liveFromStatic = finding({
      verification_tier: "tier_a_live_verified",
      framework_caveat: false,
      verification_artifact: {
        kind: "static_request_template",
        not_executed: true,
        format: "curl",
      },
    });
    expect(isLiveBlindVerifiedFinding(liveFromStatic)).toBe(true);
    expect(isStaticVerificationTemplate(liveFromStatic)).toBe(false);
    expect(isSandboxExecutedFinding(liveFromStatic)).toBe(true);
    expect(hasFrameworkCaveat(liveFromStatic)).toBe(false);

    const isolatedScript = finding({
      verification_tier: "tier_b_script",
      framework_caveat: true,
    });
    expect(hasFrameworkCaveat(isolatedScript)).toBe(true);
    expect(isSandboxExecutedFinding(isolatedScript)).toBe(true);

    const unreproWithOldSandbox = finding({
      verification_tier: "unreproducible",
      verification_status: "unreproducible",
      verification_artifact: {
        kind: "sandbox_executed",
        not_executed: false,
        format: "script",
      },
    });
    expect(isUnreproducibleFinding(unreproWithOldSandbox)).toBe(true);
    expect(isSandboxExecutedFinding(unreproWithOldSandbox)).toBe(false);
    expect(hasFrameworkCaveat(unreproWithOldSandbox)).toBe(false);

    const incomplete = finding({
      verification_tier: "tier_c_static",
      verification_status: "report_incomplete",
    });
    expect(isReportIncompleteFinding(incomplete)).toBe(true);
  });
});

describe("CreateAgentTaskDialog — Live Blind Verification config", () => {
  function setupDialogMocks() {
    vi.spyOn(apiClient, "get").mockResolvedValue({ data: { items: [], total: 0 } });
    vi.spyOn(api, "getAllProjects").mockResolvedValue([
      {
        id: "proj-v13",
        name: "ShopApp",
        source_type: "repository",
        default_branch: "main",
        owner_id: "user-1",
        repository_url: "https://example.test/shop.git",
        programming_languages: "Python",
        is_active: true,
        created_at: "",
        updated_at: "",
        current_user_role: "member",
      },
    ]);
    vi.spyOn(api, "getProjectBranches").mockResolvedValue({
      branches: ["main"],
      default_branch: "main",
    });
  }

  it("keeps live_verification omitted when left in default disabled mode", async () => {
    setupDialogMocks();
    const user = userEvent.setup();
    const save = vi.fn().mockResolvedValue({ id: "task-v13-default" });

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <CreateAgentTaskDialog open onOpenChange={vi.fn()} createStaticTask={save} initialProjectId="proj-v13" />
      </MemoryRouter>,
    );

    await screen.findByText("main");
    await user.click(screen.getByRole("button", { name: "创建并启动审计" }));
    await waitFor(() => expect(save).toHaveBeenCalledTimes(1));
    expect(save.mock.calls[0][0]).not.toHaveProperty("live_verification");
  });

  it("submits managed_stack live_verification with trigger severities and allow_dependency_cache", async () => {
    setupDialogMocks();
    const user = userEvent.setup();
    const save = vi.fn().mockResolvedValue({ id: "task-v13-managed" });

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <CreateAgentTaskDialog open onOpenChange={vi.fn()} createStaticTask={save} initialProjectId="proj-v13" />
      </MemoryRouter>,
    );

    await screen.findByText("main");

    // Collapsible section defaults closed with Disabled
    const liveSection = document.querySelector("[data-live-verification-section]") as HTMLDetailsElement;
    expect(liveSection).not.toBeNull();
    expect(liveSection.open).toBe(false);

    await user.click(within(liveSection).getByText("实境盲测验证"));
    expect(liveSection.open).toBe(true);

    // Select Managed Stack
    await user.click(within(liveSection).getByRole("combobox", { name: "验证模式" }));
    await user.click(await screen.findByRole("option", { name: "自动托管栈（隔离 Docker）" }));

    await user.click(within(liveSection).getByRole("checkbox", { name: /允许托管栈构建使用依赖缓存/ }));
    await user.click(within(liveSection).getByRole("radio", { name: /全部有效漏洞/ }));

    await user.click(screen.getByRole("button", { name: "创建并启动审计" }));
    await waitFor(() => expect(save).toHaveBeenCalledTimes(1));

    expect(save).toHaveBeenCalledWith(
      expect.objectContaining({
        project_id: "proj-v13",
        live_verification: {
          mode: "managed_stack",
          trigger_severities: ["critical", "high", "medium", "low"],
          allow_dependency_cache: true,
        },
      }),
    );
  });

  it("validates external_staging URL and submits optional key/value credentials without echoing them", async () => {
    setupDialogMocks();
    const user = userEvent.setup();
    const save = vi.fn().mockResolvedValue({ id: "task-v13-staging" });

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <CreateAgentTaskDialog open onOpenChange={vi.fn()} createStaticTask={save} initialProjectId="proj-v13" />
      </MemoryRouter>,
    );

    await screen.findByText("main");
    const liveSection = document.querySelector("[data-live-verification-section]") as HTMLDetailsElement;
    await user.click(within(liveSection).getByText("实境盲测验证"));

    await user.click(within(liveSection).getByRole("combobox", { name: "验证模式" }));
    await user.click(await screen.findByRole("option", { name: "外部 Staging URL" }));

    // Empty staging URL blocks submission
    await user.click(screen.getByRole("button", { name: "创建并启动审计" }));
    expect(save).not.toHaveBeenCalled();
    expect(within(liveSection).getByRole("alert")).toHaveTextContent("请输入有效的 http:// 或 https:// Staging 地址");

    await user.type(within(liveSection).getByLabelText("Staging 目标地址"), "https://staging.shop.internal");
    await user.click(within(liveSection).getByRole("checkbox", { name: /允许内网 \/ 回环 Staging 地址/ }));
    await user.click(within(liveSection).getByRole("button", { name: "添加凭据" }));

    const keyInput = within(liveSection).getByPlaceholderText("键名（如 Cookie、Authorization、username）");
    const valInput = within(liveSection).getByPlaceholderText("凭据值");
    expect(valInput).toHaveAttribute("type", "password");

    await user.type(keyInput, "Authorization");
    await user.type(valInput, "Bearer secret-token-999");

    await user.click(screen.getByRole("button", { name: "创建并启动审计" }));
    await waitFor(() => expect(save).toHaveBeenCalledTimes(1));

    expect(save).toHaveBeenCalledWith(
      expect.objectContaining({
        project_id: "proj-v13",
        live_verification: {
          mode: "external_staging",
          staging_url: "https://staging.shop.internal",
          allow_private_staging: true,
          trigger_severities: ["critical", "high"],
          staging_credentials: { Authorization: "Bearer secret-token-999" },
        },
      }),
    );
  });
});

describe("VerificationPacketCard — Live Blind Status, Caveat, Transcript & On-Demand Reproduce", () => {
  it("renders tier_a_live_verified badge, enrichment note, evidence summary, and collapsible sanitized HTTP transcript", async () => {
    const user = userEvent.setup();
    const liveFinding = finding({
      id: "f-live-1",
      task_id: "task-v13",
      verification_tier: "tier_a_live_verified",
      verification_status: "live_confirmed",
      is_verified: true,
      framework_caveat: false,
      poc_output: "Observed canary sl_canary_abc123 reflected in admin invoice response.",
      blind_repro: {
        verdict: "live_reproduced",
        mode: "managed_stack",
        target_origin: "http://127.0.0.1:49210",
        attempts: 2,
        enrichment_used: true,
        duration_ms: 1420,
        evidence_summary: "Observed canary sl_canary_abc123 reflected in admin invoice response.",
        http_transcript: [
          {
            step: 1,
            request: {
              method: "POST",
              path: "/api/v1/login",
              headers: { Authorization: "Bearer abc...[REDACTED len=24]" },
              body: { username: "tester" },
            },
            status_code: 200,
            headers: { "content-type": "application/json" },
            body_preview: '{"ok":true}',
            duration_ms: 48,
            error: null,
          },
          {
            step: 2,
            request: { method: "GET", path: "/api/v1/invoices/2?q=sl_canary_abc123" },
            status_code: 200,
            headers: { "content-type": "application/json" },
            body_preview: '{"owner":"admin","echo":"sl_canary_abc123"}',
            duration_ms: 63,
            error: null,
          },
        ],
      },
    });

    render(<VerificationPacketCard finding={liveFinding} taskId="task-v13" />);

    expect(document.querySelector('[data-verification-status="tier_a_live_verified"]')).toHaveTextContent("实弹盲测已复现");
    expect(document.querySelector("[data-framework-caveat]")).toBeNull();
    expect(document.querySelector("[data-enrichment-retried]")).toBeVisible();
    expect(screen.getByText("Observed canary sl_canary_abc123 reflected in admin invoice response.")).toBeVisible();

    // Collapsible HTTP transcript starts collapsed and expands on click
    const transcriptDetails = document.querySelector("[data-http-transcript]") as HTMLDetailsElement;
    expect(transcriptDetails).not.toBeNull();
    expect(transcriptDetails.open).toBe(false);

    await user.click(within(transcriptDetails).getByText("脱敏 HTTP 交互记录（2 步）"));
    expect(transcriptDetails.open).toBe(true);
    expect(within(transcriptDetails).getByText("/api/v1/login")).toBeVisible();
    expect(within(transcriptDetails).getByText("/api/v1/invoices/2?q=sl_canary_abc123")).toBeVisible();
    expect(within(transcriptDetails).getByText("48 ms")).toBeVisible();
    expect(within(transcriptDetails).getByText("63 ms")).toBeVisible();
    expect(within(transcriptDetails).getByText(/REDACTED/)).toBeVisible();
  });

  it("shows honest framework_caveat notice on tier_b_script, and upgrades card live after on-demand Blind Reproduce", async () => {
    const user = userEvent.setup();
    const onFindingUpdated = vi.fn();
    const onSlicesExpanded = vi.fn();

    const scriptFinding = finding({
      id: "f-script-1",
      task_id: "task-v13",
      verification_tier: "tier_b_script",
      framework_caveat: true,
      verification_artifact: {
        kind: "sandbox_executed",
        not_executed: false,
        format: "script",
        framework_caveat: true,
        framework_caveat_reason: "Verified via mock driver without Shiro filter chain.",
      },
      poc_code: "python3 poc.py",
      poc_output: "Local parser triggered",
    });

    const upgradedFinding = finding({
      ...scriptFinding,
      verification_tier: "tier_a_live_verified",
      verification_status: "live_confirmed",
      status: "verified",
      is_verified: true,
      framework_caveat: false,
      blind_repro: {
        verdict: "live_reproduced",
        mode: "external_staging",
        target_origin: "https://staging.acme.test",
        attempts: 1,
        enrichment_used: false,
        duration_ms: 820,
        evidence_summary: "Returned 200 with admin record email=ceo@acme.test on unauthorized token.",
        http_transcript: [
          {
            step: 1,
            request: { method: "GET", path: "/api/admin/users/1" },
            status_code: 200,
            body_preview: '{"email":"ceo@acme.test"}',
            duration_ms: 110,
            error: null,
          },
        ],
      },
    });

    const reproSpy = vi.spyOn(agentTasksApi, "blindReproduceAgentFinding").mockResolvedValue({
      task_id: "task-v13",
      finding_id: "f-script-1",
      verdict: "live_reproduced",
      verification_tier: "tier_a_live_verified",
      status: "verified",
      is_verified: true,
      framework_caveat: false,
      blind_repro: upgradedFinding.blind_repro!,
      finding: upgradedFinding,
    });

    render(
      <VerificationPacketCard
        finding={scriptFinding}
        taskId="task-v13"
        onFindingUpdated={onFindingUpdated}
        onSlicesExpanded={onSlicesExpanded}
      />,
    );

    // Honest framework_caveat notice strip is shown on tier_b_script along with backend reason
    const caveat = document.querySelector("[data-framework-caveat]");
    expect(caveat).not.toBeNull();
    expect(caveat).toHaveTextContent("隔离脚本校验提示");
    expect(caveat).toHaveTextContent("Verified via mock driver without Shiro filter chain.");

    // Trigger on-demand Blind Reproduce dialog
    await user.click(screen.getByRole("button", { name: "盲测复现" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("实境盲测复现")).toBeVisible();

    await user.click(within(dialog).getByRole("radio", { name: "外部 Staging URL" }));
    await user.type(within(dialog).getByLabelText("Staging 目标地址"), "https://staging.acme.test");
    await user.click(within(dialog).getByRole("checkbox", { name: /允许内网 \/ 回环 Staging 地址/ }));
    await user.click(within(dialog).getByRole("button", { name: "添加凭据" }));
    await user.type(within(dialog).getByPlaceholderText("键名（如 Cookie、Authorization、username）"), "Cookie");
    await user.type(within(dialog).getByPlaceholderText("凭据值"), "sid=demo12345");

    await user.click(within(dialog).getByRole("button", { name: "开始盲测复现" }));

    await waitFor(() => expect(reproSpy).toHaveBeenCalledTimes(1));
    expect(reproSpy).toHaveBeenCalledWith("task-v13", "f-script-1", {
      mode: "external_staging",
      staging_url: "https://staging.acme.test",
      allow_private_staging: true,
      staging_credentials: { Cookie: "sid=demo12345" },
      enable_enrichment_retry: true,
    });

    // Dialog displays live updated result & callbacks fire
    expect(await within(dialog).findByText(/Returned 200 with admin record/)).toBeVisible();
    expect(onFindingUpdated).toHaveBeenCalledWith(expect.objectContaining({ verification_tier: "tier_a_live_verified" }));
    expect(onSlicesExpanded).toHaveBeenCalledTimes(1);

    // Close dialog -> underlying card upgraded to tier_a_live_verified and framework_caveat removed
    await user.keyboard("{Escape}");
    expect(document.querySelector('[data-verification-status="tier_a_live_verified"]')).toHaveTextContent("实弹盲测已复现");
    expect(document.querySelector("[data-framework-caveat]")).toBeNull();
  });

  it("renders unreproducible and report_incomplete states with missing preconditions", () => {
    const incompleteFinding = finding({
      id: "f-inc-1",
      task_id: "task-v13",
      verification_tier: "tier_c_static",
      verification_status: "report_incomplete",
      blind_repro: {
        verdict: "report_incomplete",
        mode: "managed_stack",
        attempts: 1,
        evidence_summary: "Endpoint requires CSRF token not documented in report.",
        missing_info: ["Valid X-CSRF-Token header from /csrf endpoint", "Admin role session cookie"],
        http_transcript: [],
      },
    });

    const { rerender } = render(<VerificationPacketCard finding={incompleteFinding} taskId="task-v13" />);
    expect(document.querySelector('[data-verification-status="report_incomplete"]')).toHaveTextContent("报告信息不足");
    const missingBox = document.querySelector("[data-missing-preconditions]");
    expect(missingBox).not.toBeNull();
    expect(missingBox).toHaveTextContent("Valid X-CSRF-Token header from /csrf endpoint");

    const unreproFinding = finding({
      id: "f-unrepro-1",
      task_id: "task-v13",
      verification_tier: "unreproducible",
      verification_status: "unreproducible",
      blind_repro: {
        verdict: "unreproducible_likely_fp",
        mode: "external_staging",
        attempts: 1,
        evidence_summary: "Server returned 403 Forbidden enforced by ShiroFilter.",
        http_transcript: [],
      },
    });

    rerender(<VerificationPacketCard finding={unreproFinding} taskId="task-v13" />);
    expect(document.querySelector('[data-verification-status="unreproducible"]')).toHaveTextContent("盲测无法复现");
    expect(screen.queryByText("沙箱动态实测")).toBeNull();
  });
});

describe("StageVerificationView — v13 live & unreproducible breakdown", () => {
  it("displays tier_a_live_verified and unreproducible counts and filters cleanly", async () => {
    const user = userEvent.setup();
    const findingsList = [
      finding({
        id: "f-live",
        title: "Live Verified SSRF",
        verification_tier: "tier_a_live_verified",
        critic_verdict: "accepted",
      }),
      finding({
        id: "f-unrepro",
        title: "Guarded Admin Endpoint",
        verification_tier: "unreproducible",
        critic_verdict: "accepted",
      }),
      finding({
        id: "f-static",
        title: "Static SQLi Template",
        verification_tier: "tier_c_static",
        critic_verdict: "accepted",
      }),
    ];

    const v13Task = task({
      repo_stats: {
        stage_telemetry: {
          eta_seconds: null,
          critic_funnel: {
            candidates: 3,
            hard_gate_passed: 3,
            accepted: 3,
            downgraded: 0,
            rejected_fp: 0,
            arbitrated: 0,
          },
          verification_breakdown: {
            tier_a_live_verified: 1,
            tier_a_poc: 0,
            tier_b_script: 0,
            tier_c_static: 1,
            unreproducible: 1,
            unverified: 0,
            dual_proof_verified: 0,
          },
        },
      },
    });

    render(
      <StageVerificationView
        task={v13Task}
        findings={findingsList}
        onSelectFinding={vi.fn()}
      />,
    );

    const liveMetric = document.querySelector('[data-breakdown-tier="tier_a_live_verified"]');
    const unreproMetric = document.querySelector('[data-breakdown-tier="unreproducible"]');
    expect(liveMetric).not.toBeNull();
    expect(liveMetric).toHaveTextContent("1");
    expect(unreproMetric).not.toBeNull();
    expect(unreproMetric).toHaveTextContent("1");

    // Filter to Live Blind only
    await user.click(screen.getByRole("button", { name: /实弹盲测\s*1/ }));
    expect(screen.getByText("Live Verified SSRF")).toBeVisible();
    expect(screen.queryByText("Guarded Admin Endpoint")).toBeNull();

    // Filter to Unreproducible only
    await user.click(screen.getByRole("button", { name: /无法复现\s*1/ }));
    expect(screen.getByText("Guarded Admin Endpoint")).toBeVisible();
    expect(screen.queryByText("Live Verified SSRF")).toBeNull();
  });
});

describe("EngineDoctorPanel — Managed Networks Count & Cleanup Toast", () => {
  it("renders managed_networks alongside containers & volumes and reports networks_removed in cleanup toast", async () => {
    const user = userEvent.setup();
    authState.isAdmin = true;
    authState.user = { id: "admin-1", role: "admin" };

    vi.spyOn(systemHealthApi, "getRuntimeHealth")
      .mockResolvedValueOnce(makeHealthReport({ managed_containers: 2, managed_volumes: 1, managed_networks: 3 }))
      .mockResolvedValueOnce(
        makeHealthReport({
          managed_containers: 0,
          managed_volumes: 0,
          managed_networks: 0,
          docker: {
            available: true,
            status: "READY",
            server_version: "27.4.0",
            os_type: "linux",
            architecture: "arm64",
            mem_total_bytes: 16 * 1024 * 1024 * 1024,
            cpus: 8,
            error: null,
            managed_containers: 0,
            managed_volumes: 0,
            managed_networks: 0,
          },
        }),
      );

    vi.mocked(obsApi.cleanupManagedSandboxes).mockResolvedValue({
      containers_removed: 2,
      volumes_removed: 1,
      networks_removed: 3,
      temp_dirs_removed: 4,
      errors: [],
    } as obsApi.CleanupManagedSandboxesResult);

    render(<EngineDoctorPanel />);

    const strip = await waitFor(() => {
      const el = document.querySelector("[data-managed-sandboxes]");
      expect(el).not.toBeNull();
      return el as HTMLElement;
    });
    expect(strip.querySelector("[data-managed-containers]")?.textContent).toBe("2");
    expect(strip.querySelector("[data-managed-volumes]")?.textContent).toBe("1");
    expect(strip.querySelector("[data-managed-networks]")?.textContent).toBe("3");

    await user.click(screen.getByRole("button", { name: "清理托管沙箱与临时缓存" }));
    await waitFor(() => expect(obsApi.cleanupManagedSandboxes).toHaveBeenCalledTimes(1));

    expect(toastSpies.success).toHaveBeenCalledWith(
      "已清理 2 个容器、1 个数据卷、3 个网络、4 个临时目录",
    );
    await waitFor(() => {
      expect(document.querySelector("[data-managed-networks]")?.textContent).toBe("0");
    });
  });
});

describe("Wave 13C ZH/EN i18n key & placeholder parity", () => {
  it.each([
    ["agent", zhAgent as Record<string, string>, enAgent as Record<string, string>],
    ["common", zhCommon as Record<string, string>, enCommon as Record<string, string>],
    ["system", zhSystem as Record<string, string>, enSystem as Record<string, string>],
  ])("maintains exact ZH/EN key and placeholder parity for %s", (_ns, zhDict, enDict) => {
    const zhKeys = Object.keys(zhDict).sort();
    const enKeys = Object.keys(enDict).sort();
    expect(enKeys).toEqual(zhKeys);

    for (const key of zhKeys) {
      expect(zhDict[key].trim().length, `zh:${key}`).toBeGreaterThan(0);
      expect(enDict[key].trim().length, `en:${key}`).toBeGreaterThan(0);
      expect(extractPlaceholders(enDict[key]), `placeholders:${key}`).toEqual(
        extractPlaceholders(zhDict[key]),
      );
    }
  });
});

describe("v13.1 collapseRepeatedTreeNodes", () => {
  const mkNode = (
    overrides: Partial<agentTasksApi.AgentTreeNode> & Pick<agentTasksApi.AgentTreeNode, "agent_id" | "agent_name" | "agent_type">,
  ): agentTasksApi.AgentTreeNode => ({
    id: overrides.agent_id,
    parent_agent_id: "orchestrator",
    depth: 1,
    task_description: null,
    knowledge_modules: null,
    status: "completed",
    iterations: 1,
    tool_calls: 1,
    tokens_used: 100,
    findings_count: 0,
    duration_ms: 1000,
    result_summary: null,
    children: [],
    ...overrides,
  });

  it("collapses 13 repeated verifier retries while keeping distinct hunter slices separate", () => {
    const retries = Array.from({ length: 13 }, (_, idx) =>
      mkNode({
        agent_id: `verifier-${idx + 1}`,
        agent_name: "Verify shiro-onlinesessionfactory-deser",
        agent_type: "verifier",
        status: idx === 12 ? "completed" : "failed",
      }),
    );
    const hunters = [
      mkNode({
        agent_id: "hunter-1",
        agent_name: "Related sinks: ruoyi-common",
        agent_type: "hunter",
        slice_id: "slice-a",
      }),
      mkNode({
        agent_id: "hunter-2",
        agent_name: "Related sinks: ruoyi-common",
        agent_type: "hunter",
        slice_id: "slice-b",
      }),
      mkNode({
        agent_id: "hunter-3",
        agent_name: "Related sinks: ruoyi-common",
        agent_type: "hunter",
        slice_id: "slice-a",
      }),
    ];
    const collapsed = collapseRepeatedTreeNodes([...retries, ...hunters]);
    expect(collapsed).toHaveLength(3);
    expect(collapsed[0].agent_id).toBe("verifier-13");
    expect(collapsed[0].repeatCount).toBe(13);
    expect(collapsed[1].agent_id).toBe("hunter-3");
    expect(collapsed[1].repeatCount).toBe(2);
    expect(collapsed[2].agent_id).toBe("hunter-2");
    expect(collapsed[2].repeatCount).toBeUndefined();
  });
});
