import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import enProjects from "@/i18n/locales/en/projects";
import zhProjects from "@/i18n/locales/zh/projects";
import { apiClient } from "@/shared/api/serverClient";
import * as utils from "@/shared/utils/utils";
import * as automationApi from "@/shared/api/automation";
import type { ProjectSchedule, ProjectWebhook } from "@/shared/api/automation";
import { AutomationTab } from "../AutomationTab";

function makeWebhook(overrides: Partial<ProjectWebhook> = {}): ProjectWebhook {
  return {
    id: "wh-1",
    project_id: "proj-42",
    provider: "github",
    name: "GitHub PR Hook",
    has_secret: true,
    has_pr_token: false,
    auto_comment_pr: false,
    enabled: true,
    audit_profile: "standard",
    target_branch: "main",
    callback_path: "/webhooks/github/wh-1",
    last_triggered_at: "2026-06-01T10:00:00Z",
    last_status: "completed",
    last_task_id: "task-99",
    created_at: "2026-05-01T00:00:00Z",
    updated_at: "2026-06-01T10:00:00Z",
    ...overrides,
  };
}

function makeSchedule(overrides: Partial<ProjectSchedule> = {}): ProjectSchedule {
  return {
    id: "sch-1",
    project_id: "proj-42",
    name: "Nightly main",
    cron_expr: "0 2 * * *",
    branch: "main",
    audit_profile: "standard",
    enabled: true,
    last_run_at: "2026-06-01T02:00:00Z",
    next_run_at: "2026-06-02T02:00:00Z",
    last_status: "completed",
    last_task_id: "task-55",
    created_at: "2026-05-01T00:00:00Z",
    updated_at: "2026-06-01T02:00:00Z",
    ...overrides,
  };
}

function extractPlaceholders(template: string): string[] {
  const matches = template.match(/\{\{[^}]+\}\}/g) ?? [];
  return [...new Set(matches)].sort();
}

beforeEach(async () => {
  await i18n.changeLanguage("en-US");
  vi.spyOn(automationApi, "getProjectWebhooks").mockResolvedValue([makeWebhook()]);
  vi.spyOn(automationApi, "getProjectSchedules").mockResolvedValue([makeSchedule()]);
  vi.spyOn(automationApi, "getProjectAlertChannels").mockResolvedValue([]);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("AutomationTab", () => {
  it("lists webhooks with callback URL, keeps auto_comment_pr off by default, and sends false on create", async () => {
    const user = userEvent.setup();
    const copySpy = vi.spyOn(utils, "copyToClipboard").mockResolvedValue(undefined);
    const createdWebhook = makeWebhook({
      id: "wh-2",
      provider: "gitlab",
      name: "GitLab MR Hook",
      audit_profile: "deep",
      target_branch: "release",
      callback_path: "/webhooks/gitlab/wh-2",
    });
    const createSpy = vi
      .spyOn(automationApi, "createProjectWebhook")
      .mockResolvedValue(createdWebhook);

    render(<AutomationTab projectId="proj-42" />);

    const expectedUrl = `${window.location.origin}/api/v1/webhooks/github/wh-1`;
    expect(await screen.findByText(expectedUrl)).toBeInTheDocument();
    expect(screen.getByText("GitHub PR Hook")).toBeInTheDocument();
    expect(screen.getByText("Task task-99")).toBeInTheDocument();

    // Copy callback URL
    await user.click(
      screen.getByRole("button", { name: "Copy callback URL for GitHub PR Hook" }),
    );
    expect(copySpy).toHaveBeenCalledWith(expectedUrl);

    // Ensure auto_comment_pr checkbox is unchecked by default
    const autoCommentCheckbox = screen.getByRole("checkbox", {
      name: "Post inline comments on PRs",
    });
    expect(autoCommentCheckbox).not.toBeChecked();
    expect(
      screen.getByText(/Off by default\. Enabling this posts inline audit comments/i),
    ).toBeInTheDocument();

    // Fill create webhook form via ThemedSelect controls
    await user.type(screen.getByLabelText("Webhook name"), "GitLab MR Hook");
    await user.click(screen.getByRole("combobox", { name: "Provider" }));
    await user.click(await screen.findByRole("option", { name: "GitLab" }));
    const webhookSection = screen.getByRole("region", { name: "PR Webhooks" });
    await user.click(within(webhookSection).getByRole("combobox", { name: "Audit depth" }));
    await user.click(await screen.findByRole("option", { name: "Deep" }));
    await user.type(screen.getByLabelText("Target branch"), "release");
    await user.type(screen.getByLabelText("HMAC secret"), "s3cr3t-value");

    await user.click(screen.getByRole("button", { name: "Add webhook" }));

    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledWith("proj-42", {
        provider: "gitlab",
        name: "GitLab MR Hook",
        secret: "s3cr3t-value",
        auto_comment_pr: false,
        enabled: true,
        audit_profile: "deep",
        target_branch: "release",
      });
    });
    expect(await screen.findByText("GitLab MR Hook")).toBeInTheDocument();
    expect(autoCommentCheckbox).not.toBeChecked();
  });

  it("sends auto_comment_pr true when explicitly checked, then resets it to false", async () => {
    const user = userEvent.setup();
    const createSpy = vi
      .spyOn(automationApi, "createProjectWebhook")
      .mockResolvedValue(makeWebhook({ id: "wh-3", name: "Comment Hook", auto_comment_pr: true }));

    render(<AutomationTab projectId="proj-42" />);
    await screen.findByText("GitHub PR Hook");

    const checkbox = screen.getByRole("checkbox", { name: "Post inline comments on PRs" });
    await user.type(screen.getByLabelText("Webhook name"), "Comment Hook");
    await user.type(screen.getByLabelText("HMAC secret"), "top-secret");
    await user.type(screen.getByLabelText("PR token (optional)"), "ghp_example");
    await user.click(checkbox);
    expect(checkbox).toBeChecked();

    await user.click(screen.getByRole("button", { name: "Add webhook" }));

    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledWith("proj-42", {
        provider: "github",
        name: "Comment Hook",
        secret: "top-secret",
        pr_token: "ghp_example",
        auto_comment_pr: true,
        enabled: true,
        audit_profile: "standard",
      });
    });
    expect(checkbox).not.toBeChecked();
  });

  it("creates a schedule with preset, handles custom cron validation, and triggers Run Now", async () => {
    const user = userEvent.setup();
    const createScheduleSpy = vi.spyOn(automationApi, "createProjectSchedule").mockResolvedValue(
      makeSchedule({
        id: "sch-2",
        name: "Six-hour sweep",
        cron_expr: "0 */6 * * *",
        branch: "develop",
        audit_profile: "quick",
      }),
    );
    const runNowSpy = vi
      .spyOn(automationApi, "runProjectScheduleNow")
      .mockResolvedValue({ task_id: "task-101", status: "queued" });
    vi.mocked(automationApi.getProjectSchedules)
      .mockResolvedValueOnce([makeSchedule()])
      .mockResolvedValueOnce([
        makeSchedule({ last_status: "queued", last_task_id: "task-101" }),
      ]);

    render(<AutomationTab projectId="proj-42" defaultBranch="main" />);
    await screen.findByText("Nightly main");

    // Validation check for invalid cron
    await user.type(screen.getByLabelText("Schedule name"), "Bad Cron");
    const cronInput = screen.getByLabelText("Cron expression (UTC)");
    await user.clear(cronInput);
    await user.type(cronInput, "invalid cron");
    await user.click(screen.getByRole("button", { name: "Add schedule" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Enter a schedule name and a valid 5-field cron expression.",
    );
    expect(createScheduleSpy).not.toHaveBeenCalled();

    // Select preset "Every 6h"
    await user.clear(screen.getByLabelText("Schedule name"));
    await user.type(screen.getByLabelText("Schedule name"), "Six-hour sweep");
    await user.click(screen.getByRole("combobox", { name: "Frequency preset" }));
    await user.click(await screen.findByRole("option", { name: "Every 6h" }));
    expect(cronInput).toHaveValue("0 */6 * * *");

    const branchInput = screen.getByLabelText("Branch");
    await user.clear(branchInput);
    await user.type(branchInput, "develop");

    const scheduleSection = screen.getByRole("region", { name: "Scheduled Audits" });
    await user.click(within(scheduleSection).getByRole("combobox", { name: "Audit depth" }));
    await user.click(await screen.findByRole("option", { name: "Quick" }));

    await user.click(screen.getByRole("button", { name: "Add schedule" }));

    await waitFor(() => {
      expect(createScheduleSpy).toHaveBeenCalledWith("proj-42", {
        name: "Six-hour sweep",
        cron_expr: "0 */6 * * *",
        branch: "develop",
        audit_profile: "quick",
        enabled: true,
      });
    });
    expect(await screen.findByText("Six-hour sweep")).toBeInTheDocument();

    // Run Now on existing schedule
    await user.click(screen.getByRole("button", { name: "Run schedule Nightly main now" }));
    await waitFor(() => {
      expect(runNowSpy).toHaveBeenCalledWith("proj-42", "sch-1");
    });
    await waitFor(() => {
      expect(automationApi.getProjectSchedules).toHaveBeenCalledTimes(2);
    });
  });

  it("toggles and deletes webhooks and schedules", async () => {
    const user = userEvent.setup();
    const updateWhSpy = vi
      .spyOn(automationApi, "updateProjectWebhook")
      .mockResolvedValue(makeWebhook({ enabled: false }));
    const deleteWhSpy = vi
      .spyOn(automationApi, "deleteProjectWebhook")
      .mockResolvedValue(undefined);
    const updateSchSpy = vi
      .spyOn(automationApi, "updateProjectSchedule")
      .mockResolvedValue(makeSchedule({ enabled: false }));
    const deleteSchSpy = vi
      .spyOn(automationApi, "deleteProjectSchedule")
      .mockResolvedValue(undefined);

    render(<AutomationTab projectId="proj-42" />);
    await screen.findByText("GitHub PR Hook");

    await user.click(screen.getByRole("button", { name: "Disable webhook GitHub PR Hook" }));
    await waitFor(() => {
      expect(updateWhSpy).toHaveBeenCalledWith("proj-42", "wh-1", { enabled: false });
    });
    await user.click(screen.getByRole("button", { name: "Delete webhook GitHub PR Hook" }));
    await waitFor(() => {
      expect(deleteWhSpy).toHaveBeenCalledWith("proj-42", "wh-1");
    });
    expect(screen.queryByText("GitHub PR Hook")).toBeNull();

    await user.click(screen.getByRole("button", { name: "Disable schedule Nightly main" }));
    await waitFor(() => {
      expect(updateSchSpy).toHaveBeenCalledWith("proj-42", "sch-1", { enabled: false });
    });
    await user.click(screen.getByRole("button", { name: "Delete schedule Nightly main" }));
    await waitFor(() => {
      expect(deleteSchSpy).toHaveBeenCalledWith("proj-42", "sch-1");
    });
    expect(screen.queryByText("Nightly main")).toBeNull();
  });

  it("exports CycloneDX sbom.cdx.json and shows component and vulnerability counts from headers", async () => {
    const user = userEvent.setup();
    const downloadSpy = vi.spyOn(utils, "downloadBlob").mockImplementation(() => {});
    const sbomBlob = new Blob([JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.5" })], {
      type: "application/vnd.cyclonedx+json",
    });
    const getSpy = vi.spyOn(apiClient, "get").mockResolvedValue({
      data: sbomBlob,
      headers: {
        "x-sbom-components": "42",
        "x-sbom-vulnerabilities": "3",
      },
    } as never);

    render(<AutomationTab projectId="proj-42" />);
    await screen.findByText("Supply Chain SBOM (CycloneDX 1.5)");

    await user.click(screen.getByRole("button", { name: "Export sbom.cdx.json" }));

    await waitFor(() => {
      expect(getSpy).toHaveBeenCalledWith("/projects/proj-42/sbom", { responseType: "blob" });
    });
    expect(downloadSpy).toHaveBeenCalledWith(sbomBlob, "sbom.cdx.json");
    expect(await screen.findByText("Last export: sbom.cdx.json")).toBeInTheDocument();
    expect(screen.getByText("42")).toBeInTheDocument();
    expect(screen.getByText("3")).toBeInTheDocument();
  });

  it("renders empty states cleanly when no webhooks or schedules exist", async () => {
    vi.mocked(automationApi.getProjectWebhooks).mockResolvedValueOnce([]);
    vi.mocked(automationApi.getProjectSchedules).mockResolvedValueOnce([]);

    render(<AutomationTab projectId="proj-42" />);
    expect(await screen.findByText("No webhooks configured yet.")).toBeInTheDocument();
    expect(screen.getByText("No scheduled audits configured yet.")).toBeInTheDocument();
  });

  it("renders full error alert with retry when both requests fail", async () => {
    const user = userEvent.setup();
    vi.mocked(automationApi.getProjectWebhooks)
      .mockRejectedValueOnce(new Error("Webhooks unavailable"))
      .mockResolvedValueOnce([makeWebhook()]);
    vi.mocked(automationApi.getProjectSchedules)
      .mockRejectedValueOnce(new Error("Schedules unavailable"))
      .mockResolvedValueOnce([makeSchedule()]);

    render(<AutomationTab projectId="proj-42" />);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Webhooks unavailable");
    expect(alert).toHaveTextContent("Schedules unavailable");

    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("GitHub PR Hook")).toBeInTheDocument();
    expect(screen.getByText("Nightly main")).toBeInTheDocument();
  });

  it("isolates partial section load failure and disables mutations when read-only", async () => {
    vi.mocked(automationApi.getProjectWebhooks).mockRejectedValueOnce(
      new Error("Webhook load failed"),
    );

    render(<AutomationTab projectId="proj-42" canManage={false} />);
    expect(await screen.findByText("Nightly main")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("Webhook load failed");
    expect(screen.getByText(/Read-only access/i)).toBeInTheDocument();

    expect(screen.getByRole("button", { name: "Add webhook" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Add schedule" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Run schedule Nightly main now" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Export sbom.cdx.json" })).toBeEnabled();
  });

  it("maintains EN/ZH key and placeholder parity for automation keys", () => {
    const enKeys = Object.keys(enProjects)
      .filter((key) => key.startsWith("automation"))
      .sort();
    const zhKeys = Object.keys(zhProjects)
      .filter((key) => key.startsWith("automation"))
      .sort();

    expect(enKeys.length).toBeGreaterThanOrEqual(50);
    expect(zhKeys).toEqual(enKeys);

    for (const key of enKeys) {
      const enValue = enProjects[key as keyof typeof enProjects];
      const zhValue = zhProjects[key as keyof typeof zhProjects];
      expect(extractPlaceholders(zhValue)).toEqual(extractPlaceholders(enValue));
    }
  });
});
