import { cleanup, render, screen, within } from "@testing-library/react";
import { ThemeProvider } from "next-themes";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import { apiClient } from "@/shared/api/serverClient";
import { THEMES, type ThemeName } from "@/shared/config/themes";
import Dashboard from "../Dashboard";

const originalMatchMedia = window.matchMedia;
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    configurable: true,
    value: originalMatchMedia,
  });
});

function stubMatchMedia() {
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    configurable: true,
    value: vi.fn((query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    })),
  });
}

function renderDashboard(responses: Record<string, unknown>, theme?: ThemeName) {
  const data: Record<string, unknown> = {
    "/projects/overview/governance": {
      total_projects: 0,
      active_findings: 0,
      suppressed_findings: 0,
      suppression_reduction_pct: 0,
      by_domain: { security: 0, quality: 0, performance: 0 },
      by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      reachable_sca_summary: {
        total_dependencies: 0,
        total_vulnerabilities: 0,
        reachable_confirmed: 0,
        imported_only: 0,
        unreachable_dependency: 0,
        projects_with_sca: 0,
      },
      top_priority_findings: [],
    },
    "/projects/stats": {
      total_projects: 0,
      active_projects: 0,
      total_tasks: 0,
      completed_tasks: 0,
      total_issues: 0,
      resolved_issues: 0,
      avg_quality_score: 0,
    },
    "/tasks/usage-summary": {
      total_tokens: 0,
      prompt_tokens: 0,
      completion_tokens: 0,
      cached_tokens: 0,
      cache_hit_rate: 0,
      estimated_cost_usd: null,
      avg_duration_ms: 0,
      task_count: 0,
    },
    "/rules": { items: [] },
    "/prompts": { items: [] },
    "/tasks/": [],
    "/agent-tasks/": [],
    ...responses,
  };
  const get = vi.spyOn(apiClient, "get").mockImplementation(async (url) => {
    const val = data[url];
    if (val instanceof Error) throw val;
    return { data: await val };
  });
  const content = (
    <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <Dashboard />
    </MemoryRouter>
  );
  if (theme) stubMatchMedia();
  render(
    theme ? (
      <ThemeProvider attribute="data-theme" forcedTheme={theme} enableSystem={false} themes={[...THEMES]}>
        {content}
      </ThemeProvider>
    ) : (
      content
    ),
  );
  return get;
}

it("renders Active Risk Posture focal strip, priority rows, and secondary tasks without competing charts", async () => {
  const get = renderDashboard({
    "/projects/overview/governance": {
      total_projects: 4,
      active_findings: 19,
      suppressed_findings: 6,
      suppression_reduction_pct: 24.0,
      by_domain: { security: 10, quality: 5, performance: 4 },
      by_severity: { critical: 2, high: 6, medium: 7, low: 4, info: 0 },
      reachable_sca_summary: {
        total_dependencies: 80,
        total_vulnerabilities: 9,
        reachable_confirmed: 3,
        imported_only: 2,
        unreachable_dependency: 4,
        projects_with_sca: 2,
      },
      top_priority_findings: [
        {
          id: "f-crit-1",
          task_id: "task-alpha",
          project_id: "proj-1",
          project_name: "Billing API",
          title: "SQL Injection in invoice search",
          severity: "critical",
          issue_domain: "security",
          file_path: "app/invoices.py",
          line_start: 88,
          verification_tier: "tier_a_live_verified",
        },
      ],
    },
    "/tasks/usage-summary": {
      total_tokens: 125400,
      prompt_tokens: 100000,
      completion_tokens: 25400,
      cached_tokens: 45000,
      cache_hit_rate: 0.45,
      estimated_cost_usd: 0.1234,
      avg_duration_ms: 4200,
      task_count: 6,
    },
    "/rules": { items: [{ rules_count: 5, enabled_rules_count: 2 }] },
    "/agent-tasks/": [
      { id: "task-alpha", name: "Billing Sweep", status: "completed", created_at: "2026-12-20T00:00:00Z", quality_score: 91.2 },
    ],
  });

  const posture = await screen.findByRole("region", { name: "活跃风险态势" });
  expect(await within(posture).findByText("19")).toBeVisible();
  expect(within(posture).getByText("基线降噪 24.0%（已豁免 6）")).toBeVisible();
  expect(within(posture).getByText("10")).toBeVisible();
  expect(within(posture).getByText("5")).toBeVisible();
  expect(within(posture).getByText("4")).toBeVisible();
  expect(within(posture).getByText("可达 SCA")).toBeVisible();
  expect(within(posture).getByText("/9")).toBeVisible();

  const priority = screen.getByRole("region", { name: "优先待处理发现" });
  const link = within(priority).getByRole("link", { name: /SQL Injection in invoice search/ });
  expect(link).toHaveAttribute("href", "/agent-audit/task-alpha");
  expect(within(priority).getByText(/app\/invoices\.py:88/)).toBeVisible();

  expect(await screen.findByText("2/5")).toBeVisible();
  expect(screen.getByText("125.4K")).toBeVisible();
  expect(screen.getByText("45.0%")).toBeVisible();
  expect(get).toHaveBeenCalledWith("/projects/overview/governance", { signal: undefined });
});

it("falls back cleanly when governance overview fails for a new/offline account", async () => {
  renderDashboard({
    "/projects/overview/governance": new Error("unavailable"),
    "/projects/stats": {
      total_projects: 2,
      active_projects: 2,
      total_tasks: 1,
      completed_tasks: 1,
      total_issues: 0,
      resolved_issues: 0,
      avg_quality_score: 95.0,
    },
  });

  const posture = await screen.findByRole("region", { name: "活跃风险态势" });
  expect(await within(posture).findByText("0", { selector: ".sr-only" })).toBeInTheDocument();
  expect(within(posture).queryByText("可达 SCA")).toBeNull();
  expect(screen.getByText("当前没有高危或严重级别的活跃发现")).toBeVisible();
});

it("renders the theme-specific hero numeral in tactical and arcade themes", async () => {
  renderDashboard(
    {
      "/projects/overview/governance": {
        total_projects: 1,
        active_findings: 7,
        suppressed_findings: 0,
        suppression_reduction_pct: 0,
        by_domain: { security: 7, quality: 0, performance: 0 },
        by_severity: { critical: 1, high: 2, medium: 4, low: 0, info: 0 },
        reachable_sca_summary: {
          total_dependencies: 0,
          total_vulnerabilities: 0,
          reachable_confirmed: 0,
          imported_only: 0,
          unreachable_dependency: 0,
          projects_with_sca: 0,
        },
        top_priority_findings: [],
      },
    },
    "arcade",
  );

  const posture = await screen.findByRole("region", { name: "活跃风险态势" });
  const hero = await within(posture).findByText("7", { selector: ".sr-only" });
  expect(hero.parentElement?.querySelector("svg")).not.toBeNull();
});
