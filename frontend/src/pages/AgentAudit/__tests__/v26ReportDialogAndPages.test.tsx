import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import enAgent from "@/i18n/locales/en/agent";
import zhAgent from "@/i18n/locales/zh/agent";
import enAudit from "@/i18n/locales/en/audit";
import zhAudit from "@/i18n/locales/zh/audit";
import enDashboard from "@/i18n/locales/en/dashboard";
import zhDashboard from "@/i18n/locales/zh/dashboard";
import { api as databaseApi } from "@/shared/api/database";
import * as obsApi from "@/shared/api/observabilityLab";
import { apiClient } from "@/shared/api/serverClient";
import * as utils from "@/shared/utils/utils";
import Dashboard from "@/pages/Dashboard";
import InstantAnalysis from "@/pages/InstantAnalysis";
import BenchmarkLabPage from "@/pages/BenchmarkLab";
import ReportExportDialog from "../components/ReportExportDialog";
import { task } from "./fixtures";

function extractPlaceholders(template: string): string[] {
  return [...new Set(template.match(/\{\{[^}]+\}\}/g) ?? [])].sort();
}

beforeEach(async () => {
  await act(() => i18n.changeLanguage("en-US"));
});

afterEach(async () => {
  cleanup();
  vi.restoreAllMocks();
  await act(() => i18n.changeLanguage("en-US"));
});

describe("v26 ReportExportDialog — 7 formats, sandboxed iframes, Deliverable ZIP", () => {
  it("supports all 7 formats, renders HTML v2 & Slides in sandbox='allow-scripts' iframes (no allow-same-origin), and downloads PDF/CSV/SARIF/ZIP bundle", async () => {
    const user = userEvent.setup();
    const downloadSpy = vi.spyOn(utils, "downloadBlob").mockImplementation(() => {});
    const sampleTask = task({ id: "abcdef12-3456-7890-abcd-ef1234567890", name: "Release Audit" });

    const getSpy = vi.spyOn(apiClient, "get").mockImplementation(async (url, config) => {
      const fmt = config?.params?.format;
      if (url.endsWith("/export/sarif")) {
        return { data: new Blob(['{"version":"2.1.0"}'], { type: "application/sarif+json" }) };
      }
      if (fmt === "html") {
        return { data: "<!DOCTYPE html><html><body><h1>Interactive HTML v2</h1></body></html>" };
      }
      if (fmt === "slides") {
        return { data: "<!DOCTYPE html><html><body><section>Slide 1 of 5</section></body></html>" };
      }
      if (fmt === "pdf") {
        return { data: new Blob(["%PDF-1.7"], { type: "application/pdf" }) };
      }
      if (fmt === "csv") {
        return { data: new Blob(["\uFEFFseverity,title\n"], { type: "text/csv; charset=utf-8" }) };
      }
      if (fmt === "bundle") {
        return { data: new Blob(["PK"], { type: "application/zip" }) };
      }
      if (fmt === "json") {
        return { data: { report_metadata: { task_id: sampleTask.id }, summary: {}, findings: [] } };
      }
      return { data: "# Markdown Report" };
    });

    render(<ReportExportDialog open onOpenChange={vi.fn()} task={sampleTask} findings={[]} />);

    // Verify all 7 format selector tabs are present
    const formatGroup = screen.getByRole("group", { name: "Select format" });
    for (const label of ["Markdown", "JSON", "HTML v2", "16:9 Slides", "PDF v2", "CSV", "SARIF"]) {
      expect(within(formatGroup).getByRole("button", { name: label })).toBeVisible();
    }

    // Export options collapsed by default
    const optionsToggle = screen.getByRole("button", { name: /Export options/ });
    expect(optionsToggle).toHaveAttribute("aria-expanded", "false");

    // HTML v2 -> sandboxed iframe with ONLY allow-scripts (no allow-same-origin)
    await user.click(within(formatGroup).getByRole("button", { name: "HTML v2" }));
    const htmlFrame = await screen.findByTitle("Sandboxed HTML report preview");
    expect(htmlFrame).toHaveAttribute("sandbox", "allow-scripts");
    expect(htmlFrame.getAttribute("sandbox")).not.toContain("allow-same-origin");
    expect(htmlFrame.getAttribute("srcdoc")).toContain("Interactive HTML v2");

    // 16:9 Slides -> sandboxed iframe with ONLY allow-scripts (no allow-same-origin)
    await user.click(within(formatGroup).getByRole("button", { name: "16:9 Slides" }));
    const slidesFrame = await screen.findByTitle("Sandboxed slides preview");
    expect(slidesFrame).toHaveAttribute("sandbox", "allow-scripts");
    expect(slidesFrame.getAttribute("sandbox")).not.toContain("allow-same-origin");
    expect(slidesFrame.getAttribute("srcdoc")).toContain("Slide 1 of 5");

    // Deliverable ZIP bundle button (one-click in header)
    await user.click(screen.getByRole("button", { name: "Deliverable ZIP" }));
    await waitFor(() => {
      expect(getSpy).toHaveBeenCalledWith(
        `/agent-tasks/${sampleTask.id}/report`,
        expect.objectContaining({
          params: expect.objectContaining({ format: "bundle" }),
          responseType: "blob",
        }),
      );
    });
    expect(downloadSpy).toHaveBeenCalledWith(
      expect.any(Blob),
      "shadowlens-deliverable-abcdef12.zip",
    );

    // PDF v2 download
    await user.click(within(formatGroup).getByRole("button", { name: "PDF v2" }));
    await user.click(screen.getAllByRole("button", { name: "Download PDF" })[0]);
    await waitFor(() => {
      expect(getSpy).toHaveBeenCalledWith(
        `/agent-tasks/${sampleTask.id}/report`,
        expect.objectContaining({
          params: expect.objectContaining({ format: "pdf" }),
          responseType: "blob",
        }),
      );
    });
    expect(downloadSpy).toHaveBeenCalledWith(expect.any(Blob), "shadowlens-report-abcdef12.pdf");

    // CSV download
    await user.click(within(formatGroup).getByRole("button", { name: "CSV" }));
    await user.click(screen.getAllByRole("button", { name: "Download CSV" })[0]);
    await waitFor(() => {
      expect(getSpy).toHaveBeenCalledWith(
        `/agent-tasks/${sampleTask.id}/report`,
        expect.objectContaining({
          params: expect.objectContaining({ format: "csv" }),
          responseType: "blob",
        }),
      );
    });
    expect(downloadSpy).toHaveBeenCalledWith(expect.any(Blob), "shadowlens-findings-abcdef12.csv");

    // SARIF download
    await user.click(within(formatGroup).getByRole("button", { name: "SARIF" }));
    await user.click(screen.getAllByRole("button", { name: "Download SARIF" })[0]);
    await waitFor(() => {
      expect(getSpy).toHaveBeenCalledWith(
        `/agent-tasks/${sampleTask.id}/export/sarif`,
        expect.objectContaining({ responseType: "blob" }),
      );
    });
  });
});

describe("v26 Dashboard — Active Risk Posture & Priority Rows", () => {
  it("renders governance overview posture, suppression reduction, SCA summary when projects_with_sca > 0, and priority rows", async () => {
    vi.spyOn(apiClient, "get").mockImplementation(async (url) => {
      if (url === "/projects/overview/governance") {
        return {
          data: {
            total_projects: 3,
            active_findings: 11,
            suppressed_findings: 4,
            suppression_reduction_pct: 26.7,
            by_domain: { security: 6, quality: 3, performance: 2 },
            by_severity: { critical: 1, high: 3, medium: 5, low: 2, info: 0 },
            reachable_sca_summary: {
              total_dependencies: 42,
              total_vulnerabilities: 5,
              reachable_confirmed: 2,
              imported_only: 1,
              unreachable_dependency: 2,
              projects_with_sca: 1,
            },
            top_priority_findings: [
              {
                id: "pf-1",
                task_id: "task-99",
                project_id: "proj-1",
                project_name: "Orders Service",
                title: "Command injection in export helper",
                severity: "critical",
                issue_domain: "security",
                file_path: "src/export.py",
                line_start: 41,
                verification_tier: "tier_a_poc",
              },
            ],
          },
        };
      }
      if (url === "/rules" || url === "/prompts") return { data: { items: [] } };
      if (url === "/projects/stats") {
        return {
          data: {
            total_projects: 3,
            active_projects: 3,
            total_tasks: 5,
            completed_tasks: 5,
            total_issues: 0,
            resolved_issues: 0,
            avg_quality_score: 88,
          },
        };
      }
      if (url === "/tasks/usage-summary") {
        return {
          data: {
            total_tokens: 50000,
            prompt_tokens: 40000,
            completion_tokens: 10000,
            cached_tokens: 10000,
            cache_hit_rate: 0.25,
            estimated_cost_usd: 0.05,
            avg_duration_ms: 3000,
            task_count: 5,
          },
        };
      }
      return { data: [] };
    });

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <Dashboard />
      </MemoryRouter>,
    );

    const posture = await screen.findByRole("region", { name: "Active Risk Posture" });
    expect(await within(posture).findByText("11")).toBeVisible();
    expect(within(posture).getByText("26.7% suppressed (4 muted)")).toBeVisible();
    expect(within(posture).getByText("Reachable SCA")).toBeVisible();
    expect(within(posture).getByText("/5")).toBeVisible();

    const priority = screen.getByRole("region", { name: "Top Priority Findings Requiring Action" });
    expect(within(priority).getByRole("link", { name: /Command injection in export helper/ })).toHaveAttribute(
      "href",
      "/agent-audit/task-99",
    );
  });
});

describe("v26 InstantAnalysis — domain segmented control & deterministic findings", () => {
  it("sends selected audit_domain to POST /scan/instant and displays deterministic AST/semantic hits alongside LLM findings", async () => {
    const user = userEvent.setup();
    vi.spyOn(apiClient, "get").mockResolvedValue({ data: { items: [] } });
    const postSpy = vi.spyOn(apiClient, "post").mockResolvedValue({
      data: {
        analysis_id: "ia-1",
        analysis_time: 1.4,
        audit_domain: "performance",
        quality_score: 72,
        summary: {
          total_issues: 1,
          critical_issues: 0,
          high_issues: 1,
          medium_issues: 0,
          low_issues: 0,
        },
        metrics: { complexity: 70, maintainability: 75, security: 80, performance: 55 },
        deterministic_findings: [
          {
            rule_id: "perf-blocking-async-01",
            issue_domain: "performance",
            category: "blocking_async",
            severity: "high",
            title: "Blocking requests.get in async endpoint",
            description: "Synchronous HTTP call blocks the event loop.",
            file_path: "snippet.py",
            line: 3,
            line_start: 3,
            line_end: 3,
            remediation: "Use httpx.AsyncClient.",
            engine: "performance_ast",
          },
        ],
        issues: [
          {
            type: "performance",
            severity: "medium",
            title: "Unbounded list materialization",
            description: "Large payload buffered in memory.",
            suggestion: "Stream chunks instead.",
            line: 6,
            code_snippet: "items = list(rows)",
            ai_explanation: "May exhaust worker RAM.",
          },
        ],
      },
    });

    render(<InstantAnalysis />);

    const domainGroup = screen.getByRole("group", { name: "Audit domain" });
    await user.click(within(domainGroup).getByRole("button", { name: "Performance" }));
    await user.click(screen.getByRole("button", { name: "Python" }));
    await user.click(screen.getByRole("button", { name: "Start analysis" }));

    await waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith(
        "/scan/instant",
        expect.objectContaining({
          language: "python",
          audit_domain: "performance",
        }),
      );
    });

    const results = await screen.findByRole("region", { name: "Analysis results" });
    expect(within(results).getByText("Blocking requests.get in async endpoint")).toBeVisible();
    expect(within(results).getByText("Perf AST")).toBeVisible();
    expect(within(results).getByText("Unbounded list materialization")).toBeVisible();
    expect(within(results).getByText("LLM")).toBeVisible();
  });
});

describe("v26 BenchmarkLab — adversarial metrics, delta_vs_prior, and failed cases", () => {
  it("renders v26_adversarial scorecard, deltas, per-domain & per-language tables, and expands failed cases", async () => {
    const user = userEvent.setup();
    vi.spyOn(databaseApi, "getProjects").mockResolvedValue([]);
    vi.spyOn(obsApi, "getBenchmarkComparison").mockResolvedValue({
      groups: [],
      total_tasks_analyzed: 0,
    });
    vi.spyOn(obsApi, "getBenchmarkLabRuns").mockResolvedValue({
      running: false,
      runs: [
        {
          run_id: "v26-run-2",
          created_at: "2026-12-30T08:00:00Z",
          suite: "all",
          status: "passed",
          duration_ms: 810,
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
          v26_adversarial: {
            passed: false,
            overall: {
              tp: 18,
              fn: 2,
              tn: 14,
              fp: 1,
              total_tps: 20,
              decoy_count: 15,
              decoy_rejected: 14,
              recall: 0.9,
              precision: 0.947,
              f1: 0.923,
              fp_decoy_rejection_rate: 0.933,
              duration_ms: 620,
            },
            delta_vs_prior: {
              recall_delta: 0.05,
              precision_delta: -0.02,
              f1_delta: 0.015,
              fp_rejection_delta: 0.067,
              prior_run_id: "v26-run-1",
            },
            per_domain: {
              security: {
                tp: 8,
                fn: 0,
                tn: 6,
                fp: 0,
                total_tps: 8,
                decoy_count: 6,
                decoy_rejected: 6,
                recall: 1,
                precision: 1,
                f1: 1,
                fp_decoy_rejection_rate: 1,
              },
              performance: {
                tp: 5,
                fn: 1,
                tn: 4,
                fp: 1,
                total_tps: 6,
                decoy_count: 5,
                decoy_rejected: 4,
                recall: 0.833,
                precision: 0.833,
                f1: 0.833,
                fp_decoy_rejection_rate: 0.8,
              },
            },
            per_language: {
              python: {
                tp: 10,
                fn: 1,
                tn: 7,
                fp: 0,
                total_tps: 11,
                decoy_count: 7,
                decoy_rejected: 7,
                recall: 0.909,
                precision: 1,
                f1: 0.952,
                fp_decoy_rejection_rate: 1,
              },
            },
            failed_cases: [
              {
                case_id: "adv-perf-04",
                domain: "performance",
                language: "python",
                analyzer: "performance_ast",
                kind: "false_positive",
                detail: "Decoy loop bounded by constant 3 was flagged.",
              },
            ],
          },
          summary: {
            passed_checks: 32,
            total_checks: 35,
            smoke_passed: 0,
            smoke_total: 0,
            all_passed: false,
          },
        },
      ],
    });

    render(<BenchmarkLabPage />);

    const card = await waitFor(() => {
      const el = document.querySelector("[data-v26-adversarial]");
      expect(el).not.toBeNull();
      return el as HTMLElement;
    });
    expect(within(card).getByText("+5.0%")).toBeVisible();
    expect(within(card).getByText("-2.0%")).toBeVisible();
    expect(within(card).getByText("+1.5%")).toBeVisible();
    expect(within(card).getByText("+6.7%")).toBeVisible();
    expect(within(card).getByText("vs prior run v26-run-1")).toBeVisible();
    expect(card.querySelector('[data-v26-domain="security"]')).not.toBeNull();
    expect(card.querySelector('[data-v26-domain="performance"]')).not.toBeNull();
    expect(card.querySelector('[data-v26-lang="python"]')).not.toBeNull();

    // Failed case hidden until expanded
    expect(within(card).queryByText("adv-perf-04")).toBeNull();
    await user.click(within(card).getByRole("button", { name: "Show failed cases (1)" }));
    expect(within(card).getByText("adv-perf-04")).toBeVisible();
    expect(within(card).getByText("Decoy loop bounded by constant 3 was flagged.")).toBeVisible();
  });
});

describe("v26 i18n EN/ZH parity", () => {
  it("keeps identical keys and placeholders across agent, dashboard, and audit locales", () => {
    for (const [en, zh] of [
      [enAgent, zhAgent],
      [enDashboard, zhDashboard],
      [enAudit, zhAudit],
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

describe("v26 instant JSON export preserves deterministic findings", () => {
  it("includes auditDomain, deterministicFindings, and combined issuesCount", async () => {
    const { exportInstantToJSON } = await import("@/features/reports/services/reportExport");
    let capturedBlob: Blob | null = null;
    const origCreate = URL.createObjectURL;
    const origRevoke = URL.revokeObjectURL;
    URL.createObjectURL = vi.fn((blob: Blob | MediaSource) => {
      capturedBlob = blob as Blob;
      return "blob:test-json";
    });
    URL.revokeObjectURL = vi.fn();
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    try {
      exportInstantToJSON(
        {
          quality_score: 70,
          issues: [],
          summary: {
            total_issues: 0,
            critical_issues: 0,
            high_issues: 0,
            medium_issues: 0,
            low_issues: 0,
          },
          metrics: {
            complexity: 1,
            maintainability: 80,
            security: 70,
            performance: 90,
            reliability: 80,
          },
          audit_domain: "quality",
          deterministic_findings: [
            {
              rule_id: "qual-deep-nesting",
              issue_domain: "quality",
              severity: "medium",
              title: "Deep nesting",
              line_start: 12,
            },
          ],
        },
        "python",
        0.25,
      );
      expect(capturedBlob).not.toBeNull();
      const parsed = JSON.parse(await capturedBlob!.text());
      expect(parsed.analysis.auditDomain).toBe("quality");
      expect(parsed.analysis.issuesCount).toBe(1);
      expect(parsed.analysis.llmIssuesCount).toBe(0);
      expect(parsed.analysis.deterministicFindingsCount).toBe(1);
      expect(parsed.deterministicFindings).toHaveLength(1);
      expect(parsed.deterministicFindings[0].rule_id).toBe("qual-deep-nesting");
    } finally {
      URL.createObjectURL = origCreate;
      URL.revokeObjectURL = origRevoke;
      clickSpy.mockRestore();
    }
  });
});
