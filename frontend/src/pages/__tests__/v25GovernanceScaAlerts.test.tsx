import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import * as automationApi from "@/shared/api/automation";
import * as governanceApi from "@/shared/api/governance";
import { GovernancePanel } from "@/pages/project-detail/components/GovernancePanel";
import { ReachableScaPanel } from "@/pages/project-detail/components/ReachableScaPanel";
import { AlertChannelsPanel } from "@/pages/project-detail/components/AlertChannelsPanel";

beforeEach(async () => {
  await i18n.changeLanguage("en-US");
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("GovernancePanel", () => {
  it("renders cross-run health trend, suppression rules active/expired status, and revokes rules", async () => {
    const user = userEvent.setup();
    vi.spyOn(governanceApi, "getProjectHealthTrend").mockResolvedValue({
      project_id: "p1",
      points: [
        {
          task_id: "task-aaa11111",
          created_at: "2026-06-01T00:00:00Z",
          audit_domain: "security",
          status: "completed",
          active_count: 5,
          suppressed_count: 1,
          by_severity: { critical: 1, high: 2, medium: 2, low: 0, info: 0 },
          by_domain: { security: 5, quality: 0, performance: 0 },
        },
        {
          task_id: "task-bbb22222",
          created_at: "2026-06-05T00:00:00Z",
          audit_domain: "all",
          status: "completed",
          active_count: 3,
          suppressed_count: 2,
          by_severity: { critical: 0, high: 1, medium: 2, low: 0, info: 0 },
          by_domain: { security: 1, quality: 1, performance: 1 },
        },
      ],
    });
    vi.spyOn(governanceApi, "getProjectSuppressions").mockResolvedValue({
      project_id: "p1",
      total: 2,
      items: [
        {
          id: "r-active",
          project_id: "p1",
          fingerprint: "fp-1",
          status: "accepted_risk",
          reason: "Behind WAF",
          expires_at: "2028-01-01T00:00:00Z",
          created_by: "u1",
          created_at: "2026-06-01T00:00:00Z",
          updated_at: "2026-06-01T00:00:00Z",
          finding_title: "Rate limit bypass",
          file_path: "src/api.py",
          rule_type: "rate_limit",
          issue_domain: "security",
        },
        {
          id: "r-expired",
          project_id: "p1",
          fingerprint: "fp-2",
          status: "false_positive",
          reason: "Temporary waiver",
          expires_at: "2020-01-01T00:00:00Z",
          created_by: "u1",
          created_at: "2020-01-01T00:00:00Z",
          updated_at: "2020-01-01T00:00:00Z",
          finding_title: "Old warning",
          file_path: "src/old.py",
          rule_type: "other",
          issue_domain: "quality",
        },
      ],
    });
    const deleteSpy = vi
      .spyOn(governanceApi, "deleteProjectSuppression")
      .mockResolvedValue({ deleted: true, id: "r-active" });

    render(<GovernancePanel projectId="p1" canTriage />);

    expect(await screen.findByText("task-bbb")).toBeInTheDocument();
    const activeRule = screen.getByText("Rate limit bypass").closest("li")!;
    const expiredRule = screen.getByText("Old warning").closest("li")!;
    expect(within(activeRule).getByText("Active")).toBeInTheDocument();
    expect(within(expiredRule).getByText("Expired")).toBeInTheDocument();

    // Filter to active only
    await user.click(screen.getByRole("button", { name: "Active only" }));
    expect(screen.getByText("Rate limit bypass")).toBeInTheDocument();
    expect(screen.queryByText("Old warning")).toBeNull();

    // Revoke active rule
    await user.click(screen.getByRole("button", { name: "Revoke" }));
    await waitFor(() => {
      expect(deleteSpy).toHaveBeenCalledWith("p1", "r-active");
    });
  });
});

describe("ReachableScaPanel", () => {
  it("runs offline-first scan by default, displays noise reduction KPI, call sites, and filters", async () => {
    const user = userEvent.setup();
    const scanSpy = vi.spyOn(governanceApi, "getProjectReachableSca").mockResolvedValue({
      project_id: "p1",
      summary: {
        total_dependencies: 25,
        total_vulnerabilities: 3,
        reachable_confirmed: 1,
        imported_only: 1,
        unreachable_dependency: 1,
        noise_reduction_pct: 33.3,
        source_files_scanned: 40,
      },
      findings: [
        {
          cve_id: "CVE-2020-14343",
          ecosystem: "PyPI",
          package: "pyyaml",
          installed_version: "5.3.1",
          fixed_version: "5.4",
          severity: "critical",
          summary: "FullLoader RCE",
          manifest_path: "requirements.txt",
          source: "curated",
          reachability: "reachable_confirmed",
          import_sites: [{ file_path: "app/cfg.py", line: 2 }],
          call_sites: [{ file_path: "app/cfg.py", line: 14, symbol: "load", snippet: "yaml.load(raw)" }],
          vulnerable_symbols: ["load"],
        },
        {
          cve_id: "CVE-2023-30861",
          ecosystem: "PyPI",
          package: "flask",
          installed_version: "2.2.0",
          fixed_version: "2.3.2",
          severity: "high",
          summary: "Cookie disclosure",
          manifest_path: "requirements.txt",
          source: "offline_db",
          reachability: "imported_only",
          import_sites: [{ file_path: "app/web.py", line: 1 }],
          call_sites: [],
          vulnerable_symbols: ["session"],
        },
        {
          cve_id: "CVE-2021-23337",
          ecosystem: "npm",
          package: "lodash",
          installed_version: "4.17.15",
          fixed_version: "4.17.21",
          severity: "high",
          summary: "Template injection",
          manifest_path: "package.json",
          source: "curated",
          reachability: "unreachable_dependency",
          import_sites: [],
          call_sites: [],
          vulnerable_symbols: ["template"],
        },
      ],
    });

    render(<ReachableScaPanel projectId="p1" />);
    const osvSwitch = screen.getByRole("switch", { name: "Include online OSV query" });
    expect(osvSwitch).not.toBeChecked();

    await user.click(screen.getByRole("button", { name: "Run Scan" }));
    await waitFor(() => {
      expect(scanSpy).toHaveBeenCalledWith("p1", false, expect.any(AbortSignal));
    });

    expect(await screen.findByText("33.3%")).toBeInTheDocument();
    expect(screen.getByText("app/cfg.py:14")).toBeInTheDocument();
    expect(screen.getByText("yaml.load(raw)")).toBeInTheDocument();

    // Filter to unreachable
    await user.click(screen.getByRole("button", { name: /Unreachable\s*1/i }));
    expect(screen.getByText("CVE-2021-23337")).toBeInTheDocument();
    expect(screen.queryByText("CVE-2020-14343")).toBeNull();
  });
});

describe("AlertChannelsPanel", () => {
  it("lists masked channels, creates a channel, sends a test alert, and deletes", async () => {
    const user = userEvent.setup();
    vi.spyOn(automationApi, "getProjectAlertChannels").mockResolvedValue([
      {
        id: "ch-1",
        project_id: "p1",
        name: "Ops Slack",
        provider: "slack",
        url_masked: "https://hooks.slack.com/services/***",
        has_secret: true,
        secret_preview: "••••9f3a",
        enabled: true,
        events: ["audit_completed"],
        domains: ["all"],
        min_severity: "high",
        only_if_new_findings: false,
        created_at: "2026-06-01T00:00:00Z",
        updated_at: "2026-06-01T00:00:00Z",
      },
    ]);
    const createSpy = vi.spyOn(automationApi, "createProjectAlertChannel").mockResolvedValue({
      id: "ch-2",
      project_id: "p1",
      name: "Feishu Bot",
      provider: "feishu",
      url_masked: "https://open.feishu.cn/open-apis/bot/v2/hook/***",
      has_secret: true,
      secret_preview: "••••abcd",
      enabled: true,
      events: ["audit_completed"],
      domains: ["all"],
      min_severity: "high",
      only_if_new_findings: false,
      created_at: "2026-06-02T00:00:00Z",
      updated_at: "2026-06-02T00:00:00Z",
    });
    const testSpy = vi.spyOn(automationApi, "testProjectAlertChannel").mockResolvedValue({
      channel_id: "ch-1",
      provider: "slack",
      sent: true,
      status_code: 200,
      url_masked: "https://hooks.slack.com/services/***",
      error: null,
    });
    const deleteSpy = vi.spyOn(automationApi, "deleteProjectAlertChannel").mockResolvedValue(undefined);

    render(<AlertChannelsPanel projectId="p1" canManage />);

    expect(await screen.findByText("Ops Slack")).toBeInTheDocument();
    expect(screen.getByText("https://hooks.slack.com/services/***")).toBeInTheDocument();
    expect(screen.getByText("Secret ••••9f3a")).toBeInTheDocument();

    // Test send
    await user.click(screen.getByRole("button", { name: "Send test alert to Ops Slack" }));
    await waitFor(() => {
      expect(testSpy).toHaveBeenCalledWith("p1", "ch-1");
    });

    // Create new channel
    const section = screen.getByRole("region", { name: "Outbound Alert Channels" });
    await user.type(within(section).getByLabelText("Channel name"), "Feishu Bot");
    await user.type(
      within(section).getByLabelText("Webhook URL (HTTPS)"),
      "https://open.feishu.cn/open-apis/bot/v2/hook/secret-token",
    );
    await user.type(within(section).getByLabelText("Signing secret (optional)"), "my-hmac-key");
    await user.click(within(section).getByRole("button", { name: "Add channel" }));

    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledWith("p1", {
        name: "Feishu Bot",
        provider: "feishu",
        url: "https://open.feishu.cn/open-apis/bot/v2/hook/secret-token",
        secret: "my-hmac-key",
        enabled: true,
        events: ["audit_completed"],
        domains: ["all"],
        min_severity: "high",
        only_if_new_findings: false,
      });
    });
    expect(await screen.findByText("Feishu Bot")).toBeInTheDocument();

    // Delete
    await user.click(screen.getByRole("button", { name: "Delete channel Ops Slack" }));
    await waitFor(() => {
      expect(deleteSpy).toHaveBeenCalledWith("p1", "ch-1");
    });
    expect(screen.queryByText("Ops Slack")).toBeNull();
  });
});
