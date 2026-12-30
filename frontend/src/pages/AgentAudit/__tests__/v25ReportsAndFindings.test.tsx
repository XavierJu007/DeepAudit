import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import enAgent from "@/i18n/locales/en/agent";
import zhAgent from "@/i18n/locales/zh/agent";
import enAudit from "@/i18n/locales/en/audit";
import zhAudit from "@/i18n/locales/zh/audit";
import enProjects from "@/i18n/locales/en/projects";
import zhProjects from "@/i18n/locales/zh/projects";
import * as agentApi from "@/shared/api/agentTasks";
import * as automationApi from "@/shared/api/automation";
import * as governanceApi from "@/shared/api/governance";
import * as researchApi from "@/shared/api/researchWorkbench";
import { apiClient } from "@/shared/api/serverClient";
import * as utils from "@/shared/utils/utils";
import { filteredReportMarkdown } from "../reportExport";
import { FindingsPanel } from "../components/FindingsPanel";
import ReportExportDialog from "../components/ReportExportDialog";
import { finding, task } from "./fixtures";

function extractPlaceholders(template: string): string[] {
  return [...new Set(template.match(/\{\{[^}]+\}\}/g) ?? [])].sort();
}

beforeEach(async () => {
  await i18n.changeLanguage("en-US");
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("v25 reportExport domain titles, metrics, and suppressed appendix", () => {
  it("renders Quality report title, metrics, hides CWE/PoC, and moves suppressed items to appendix", () => {
    const json = JSON.stringify({
      report_metadata: {
        project_name: "acme-service",
        task_id: "t-qual-1",
        audit_domain: "quality",
        engine_version: "v2",
        engine_mode: "standard",
        task_status: "completed",
      },
      summary: {
        total_findings: 2,
        security_score: 88,
      },
      findings: [
        {
          id: "f-q1",
          severity: "medium",
          title: "God function in handler",
          issue_domain: "quality",
          vulnerability_type: "high_complexity",
          cwe_id: "CWE-999",
          file_path: "src/handler.py",
          line_start: 10,
          line_end: 180,
          poc_code: "SHOULD_NOT_APPEAR",
          verification_tier: "tier_a_poc",
          domain_metrics: {
            cyclomatic_complexity: 24,
            cognitive_complexity: 31,
            nesting_depth: 5,
            loc: 170,
          },
          suggestion: "Split handler into smaller helpers.",
        },
        {
          id: "f-s1",
          severity: "low",
          title: "Legacy duplicate helper",
          issue_domain: "quality",
          file_path: "src/legacy.py",
          line_start: 5,
          suppressed: true,
          suppression_rule: {
            id: "rule-1",
            status: "accepted_risk",
            reason: "Scheduled for Q3 removal",
            expires_at: "2027-01-01T00:00:00Z",
          },
        },
      ],
    });

    const md = filteredReportMarkdown(json);
    expect(md).toContain("Code quality audit report");
    expect(md).not.toContain("Security audit report");
    expect(md).toContain("CC 24");
    expect(md).toContain("Cog 31");
    expect(md).not.toContain("CWE-999");
    expect(md).not.toContain("SHOULD_NOT_APPEAR");
    expect(md).toContain("Suppressed findings appendix (1)");
    expect(md).toContain("<details>");
    expect(md).toContain("Scheduled for Q3 removal");
    expect(md).toContain("Accepted risk");
  });

  it("renders Performance report title and bottleneck metrics", () => {
    const json = JSON.stringify({
      report_metadata: {
        project_name: "billing",
        audit_domain: "performance",
      },
      summary: { total_findings: 1 },
      findings: [
        {
          id: "f-p1",
          severity: "high",
          title: "N+1 query inside invoice loop",
          issue_domain: "performance",
          file_path: "src/billing.py",
          line_start: 42,
          domain_metrics: {
            bottleneck_kind: "n_plus_one",
            complexity_before: "O(N)",
            complexity_after: "O(1)",
            expected_gain: "~10x faster",
          },
        },
      ],
    });
    const md = filteredReportMarkdown(json);
    expect(md).toContain("Performance audit report");
    expect(md).toContain("Bottleneck: n_plus_one");
    expect(md).toContain("O(N) → O(1)");
    expect(md).toContain("~10x faster");
  });

  it("fetches structured JSON in ReportExportDialog for non-security tasks", async () => {
    const report = {
      report_metadata: { project_name: "perf-proj", audit_domain: "performance" },
      summary: { total_findings: 1 },
      findings: [
        {
          id: "f-1",
          severity: "high",
          title: "Blocking IO in async route",
          issue_domain: "performance",
          domain_metrics: { bottleneck_kind: "blocking_async" },
        },
      ],
    };
    const getSpy = vi.spyOn(apiClient, "get").mockResolvedValue({ data: report });
    render(
      <ReportExportDialog
        open
        onOpenChange={vi.fn()}
        task={task({ id: "task-perf", name: "Perf Sweep", audit_domain: "performance" })}
        findings={[]}
      />,
    );
    await waitFor(() => {
      expect(getSpy).toHaveBeenCalledWith(
        "/agent-tasks/task-perf/report",
        expect.objectContaining({ params: expect.objectContaining({ format: "json" }) }),
      );
    });
    expect(
      await screen.findByRole("heading", { name: /Performance audit report/ }),
    ).toBeInTheDocument();
  });
});

describe("v25 FindingsPanel suppressions, batch patch export, and PR review modal", () => {
  it("excludes suppressed findings from active list, shows reason/expiry, and revokes rules", async () => {
    const user = userEvent.setup();
    const refresh = vi.fn();
    const deleteSpy = vi
      .spyOn(governanceApi, "deleteProjectSuppression")
      .mockResolvedValue({ deleted: true, id: "rule-99" });

    const activeItem = finding({
      id: "f-active",
      title: "SQL Injection in search",
      critic_verdict: "accepted",
      verification_tier: "tier_c_static",
      suppressed: false,
    });
    const suppressedItem = finding({
      id: "f-sup",
      title: "Accepted debug flag",
      critic_verdict: "accepted",
      verification_tier: "tier_c_static",
      suppressed: true,
      suppression_rule: {
        id: "rule-99",
        status: "wont_fix",
        reason: "Internal dev-only path",
        expires_at: "2027-06-15T00:00:00Z",
      },
    });

    render(
      <FindingsPanel
        findings={[activeItem, suppressedItem]}
        legacy={false}
        canTriage
        focusId={null}
        refresh={refresh}
        taskId="task-1"
        projectId="proj-1"
      />,
    );

    // Active tab shows only the active finding
    expect(screen.getByText("SQL Injection in search")).toBeInTheDocument();
    expect(screen.queryByText("Accepted debug flag")).toBeNull();

    // Switch to Suppressed tab
    await user.click(screen.getByRole("button", { name: /Suppressed\s*1/i }));
    expect(screen.getByText("Accepted debug flag")).toBeInTheDocument();
    const suppressionMeta = document.querySelector('[data-suppression-meta="rule-99"]') as HTMLElement;
    expect(suppressionMeta).not.toBeNull();
    expect(within(suppressionMeta).getByText("Internal dev-only path")).toBeInTheDocument();
    expect(within(suppressionMeta).getByText("Won't fix")).toBeInTheDocument();

    // Revoke suppression
    await user.click(screen.getByRole("button", { name: "Revoke" }));
    await waitFor(() => {
      expect(deleteSpy).toHaveBeenCalledWith("proj-1", "rule-99");
    });
    expect(refresh).toHaveBeenCalledTimes(1);
  });

  it("opens baseline suppression dialog and patches finding with apply_to_project_baseline", async () => {
    const user = userEvent.setup();
    const refresh = vi.fn();
    const updateSpy = vi
      .spyOn(agentApi, "updateAgentFinding")
      .mockResolvedValue({ finding_id: "f-1", status: "accepted_risk" });

    render(
      <FindingsPanel
        findings={[
          finding({
            id: "f-1",
            task_id: "task-1",
            title: "Weak cipher fallback",
            critic_verdict: "accepted",
            verification_tier: "tier_c_static",
          }),
        ]}
        legacy={false}
        canTriage
        focusId={null}
        refresh={refresh}
        taskId="task-1"
        projectId="proj-1"
      />,
    );

    await user.click(screen.getByRole("button", { name: "Baseline suppress" }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("combobox", { name: "Suppression status" }));
    await user.click(await screen.findByRole("option", { name: "Accepted risk" }));
    await user.type(within(dialog).getByLabelText("Reason"), "Legacy partner API");
    await user.click(within(dialog).getByRole("button", { name: "Save baseline suppression" }));

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith("task-1", "f-1", {
        status: "accepted_risk",
        apply_to_project_baseline: true,
        suppression_reason: "Legacy partner API",
      });
    });
    expect(refresh).toHaveBeenCalledTimes(1);
  });

  it("exports .patch bundle and previews PR review in dry-run before explicit publish", async () => {
    const user = userEvent.setup();
    const downloadSpy = vi.spyOn(utils, "downloadBlob").mockImplementation(() => {});
    const patchBlob = new Blob(["diff --git a/app.py b/app.py\n"], { type: "text/x-patch" });
    const exportSpy = vi
      .spyOn(researchApi, "exportTaskPatch")
      .mockResolvedValue({ blob: patchBlob, filename: "shadowlens-task-1.patch" });

    const prSpy = vi
      .spyOn(automationApi, "runTaskPrReview")
      .mockResolvedValueOnce({
        dry_run: true,
        posted: false,
        provider: "github",
        repo: "acme/app",
        pr_number: 17,
        api_base: "https://api.github.com",
        commit_status: "failure",
        inline_comments_count: 1,
        summary_markdown: "## ShadowLens PR Review Summary\n- Active findings: 1",
        requests: [
          {
            kind: "review",
            method: "POST",
            url: "https://api.github.com/repos/acme/app/pulls/17/reviews",
            json: {
              comments: [
                {
                  path: "app.py",
                  line: 12,
                  body: "**[HIGH] [SECURITY] SQLi**\n\n```suggestion\ncursor.execute('SELECT ?', (id,))\n```",
                },
              ],
            },
          },
        ],
      })
      .mockResolvedValueOnce({
        dry_run: false,
        posted: true,
        provider: "github",
        repo: "acme/app",
        pr_number: 17,
        api_base: "https://api.github.com",
        commit_status: "failure",
        inline_comments_count: 1,
        summary_markdown: "## ShadowLens PR Review Summary",
      });

    render(
      <FindingsPanel
        findings={[finding({ id: "f-1", title: "SQLi", critic_verdict: "accepted", verification_tier: "tier_c_static" })]}
        legacy={false}
        canTriage
        focusId={null}
        refresh={vi.fn()}
        taskId="task-1"
        projectId="proj-1"
      />,
    );

    // Export .patch
    await user.click(screen.getByRole("button", { name: "Export .patch" }));
    await waitFor(() => {
      expect(exportSpy).toHaveBeenCalledWith("proj-1", "task-1");
    });
    expect(downloadSpy).toHaveBeenCalledWith(patchBlob, "shadowlens-task-1.patch");

    // Open PR/MR Review modal
    await user.click(screen.getByRole("button", { name: "PR/MR Review" }));
    const dialog = await screen.findByRole("dialog");

    // Publish button must be disabled before dry-run preview
    const publishBtn = within(dialog).getByRole("button", { name: "Publish to PR/MR" });
    expect(publishBtn).toBeDisabled();
    expect(within(dialog).getByLabelText("Only new findings vs. baseline")).toBeChecked();

    await user.type(within(dialog).getByLabelText("Repository"), "acme/app");
    await user.type(within(dialog).getByLabelText("PR / MR #"), "17");
    await user.click(within(dialog).getByRole("button", { name: "Preview (Dry Run)" }));

    await waitFor(() => {
      expect(prSpy).toHaveBeenNthCalledWith(1, "task-1", {
        provider: "github",
        repo: "acme/app",
        pr_number: 17,
        only_new: true,
        post_commit_status: false,
        dry_run: true,
      });
    });

    expect(await within(dialog).findByText(/app\.py:12/)).toBeInTheDocument();
    expect(within(dialog).getByText(/cursor\.execute/)).toBeInTheDocument();
    expect(publishBtn).toBeEnabled();

    await user.click(publishBtn);
    await waitFor(() => {
      expect(prSpy).toHaveBeenNthCalledWith(2, "task-1", {
        provider: "github",
        repo: "acme/app",
        pr_number: 17,
        only_new: true,
        post_commit_status: false,
        dry_run: false,
      });
    });
  });
});

describe("v25 i18n EN/ZH parity", () => {
  it("keeps identical keys and placeholders across agent, audit, and projects locales", () => {
    for (const [en, zh] of [
      [enAgent, zhAgent],
      [enAudit, zhAudit],
      [enProjects, zhProjects],
    ] as const) {
      const enKeys = Object.keys(en).sort();
      const zhKeys = Object.keys(zh).sort();
      expect(zhKeys).toEqual(enKeys);
      for (const key of enKeys) {
        expect(extractPlaceholders(zh[key as keyof typeof zh])).toEqual(
          extractPlaceholders(en[key as keyof typeof en]),
        );
      }
    }
  });
});
