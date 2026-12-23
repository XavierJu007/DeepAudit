import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { ThemeProvider } from "next-themes";
import { cloneElement, type ReactElement } from "react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import { apiClient } from "@/shared/api/serverClient";
import * as themeSfx from "@/shared/audio/themeSfx";
import { THEMES, type ThemeName } from "@/shared/config/themes";
import Dashboard from "../Dashboard";

// JSDOM has no layout. Give the real charts a measured width for SVG and hover events.
vi.mock("recharts", async importOriginal => ({
  ...await importOriginal<typeof import("recharts")>(),
  ResponsiveContainer: ({ children, height }: { children: ReactElement<{ width: number; height: number }>; height: number }) =>
    cloneElement(children, { width: 480, height }),
}));

const originalMatchMedia = window.matchMedia;
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  Object.defineProperty(window, "matchMedia", { writable: true, configurable: true, value: originalMatchMedia });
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
    "/projects/stats": {
      total_projects: 0, active_projects: 0, total_tasks: 0, completed_tasks: 0,
      total_issues: 0, resolved_issues: 0, avg_quality_score: 0,
    },
    "/tasks/stats": { issues_by_type: {} },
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
    "/projects/": [],
    "/tasks/": [],
    "/agent-tasks/": [],
    ...responses,
  };
  const get = vi.spyOn(apiClient, "get").mockImplementation(async url => ({ data: await data[url] }));
  const content = (
    <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <Dashboard />
    </MemoryRouter>
  );
  if (theme) stubMatchMedia();
  render(
    theme
      ? (
        <ThemeProvider attribute="data-theme" forcedTheme={theme} enableSystem={false} themes={[...THEMES]}>
          {content}
        </ThemeProvider>
      )
      : content,
  );
  return get;
}

it("renders the overview and aggregated distribution independently of rule statistics", async () => {
  let finishDistribution!: (value: { issues_by_type: Record<string, number> }) => void;
  let finishRules!: (value: { items: { rules_count: number; enabled_rules_count: number }[] }) => void;
  const responses: Record<string, unknown> = {
    "/projects/stats": { total_projects: 41, total_issues: 4, resolved_issues: 1 },
    "/tasks/stats": new Promise(resolve => { finishDistribution = resolve; }),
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
    "/rules": new Promise(resolve => { finishRules = resolve; }),
    "/prompts": { items: [] },
    "/projects/": [],
    "/tasks/": ["one", "two"].map(id => ({ id, status: "pending", created_at: "2026-01-01", quality_score: 0 })),
    "/agent-tasks/": [],
  };
  const get = renderDashboard(responses);
  expect(await screen.findByText("41")).toBeVisible();
  finishDistribution({ issues_by_type: { bug: 3, custom: 1 } });
  const legend = await screen.findByRole("list", { name: "问题类型分布" });
  const rows = within(legend).getAllByRole("listitem");
  expect(rows).toHaveLength(2);
  expect(within(rows[0]).getByText("潜在Bug")).toBeVisible();
  expect(within(rows[0]).getByText("3 (75%)")).toBeVisible();
  expect(within(rows[1]).getByText("custom")).toBeVisible();
  expect(within(rows[1]).getByText("1 (25%)")).toBeVisible();
  const slices = await screen.findAllByRole("img");
  expect(slices).toHaveLength(2);
  expect(slices[0]).toHaveAttribute("stroke", "hsl(var(--card))");
  expect(slices[0]).toHaveAttribute("stroke-width", "2");
  expect(slices[0]).toHaveAttribute("fill", "hsl(var(--severity-high))");
  expect(slices[1]).toHaveAttribute("fill", "hsl(var(--severity-info))");
  finishRules({ items: [{ rules_count: 5, enabled_rules_count: 2 }] });
  expect(await screen.findByText("2/5")).toBeVisible();
  const telemetry = await screen.findByRole("region", { name: "用量与性能遥测" });
  expect(within(telemetry).getByText("累计 Token")).toBeVisible();
  expect(within(telemetry).getByText("125.4K")).toBeVisible();
  expect(within(telemetry).getByText("Prompt 缓存命中率")).toBeVisible();
  expect(within(telemetry).getByText("45.0%")).toBeVisible();
  expect(within(telemetry).getByText("预估费用")).toBeVisible();
  expect(within(telemetry).getByText("$0.1234")).toBeVisible();
  expect(within(telemetry).getByText("平均审计耗时")).toBeVisible();
  expect(within(telemetry).getByText("4.2s")).toBeVisible();
  expect(get.mock.calls.map(([url]) => url).sort()).toEqual(Object.keys(responses).sort());
});

it("shows a single category in the legend and tooltip with a seamless, unlabeled donut", async () => {
  renderDashboard({ "/tasks/stats": { issues_by_type: { security: 42, bug: 0 } } });
  const legend = await screen.findByRole("list", { name: "问题类型分布" });
  const row = within(legend).getByRole("listitem");
  expect(within(row).getByText("安全问题")).toBeVisible();
  expect(within(row).getByText("42 (100%)")).toBeVisible();
  expect(row.querySelector('[aria-hidden="true"]')).toHaveStyle({ backgroundColor: "hsl(var(--severity-critical))" });

  await waitFor(() => {
    const slice = screen.getByRole("img");
    expect(slice).toHaveAttribute("fill", "hsl(var(--severity-critical))");
    expect(slice).toHaveAttribute("stroke", "none");
    expect(slice).toHaveAttribute("stroke-width", "0");
    expect(slice.getAttribute("d")).toContain("A 44,44");
    const svg = slice.closest("svg");
    expect(svg).not.toBeNull();
    expect(svg!.querySelector("text")).toBeNull();
  });
  fireEvent.mouseEnter(screen.getByRole("img"));
  const tooltip = await screen.findByRole("tooltip");
  expect(tooltip).toHaveClass("bg-popover", "text-popover-foreground");
  expect(tooltip).toHaveTextContent(/^安全问题42 \(100%\)$/);
  expect(tooltip.querySelector('[aria-hidden="true"]')).toHaveStyle({ backgroundColor: "hsl(var(--severity-critical))" });
});

it("distinguishes tasks finished in the same minute and keeps the full timestamp in the quality tooltip", async () => {
  const completedAt = "2026-01-06T09:15:04";
  renderDashboard({
    "/tasks/": [95.54, 100].map((score, index) => ({
      id: String(index), status: "completed", created_at: completedAt, completed_at: completedAt, quality_score: score,
    })),
  });
  const day = new Date(completedAt).toLocaleDateString("zh-CN", { month: "short", day: "numeric" });
  const secondTick = await screen.findByText(`${day} #2`);
  expect(screen.getByText(day)).toBeVisible();
  const chart = secondTick.closest(".recharts-wrapper")!;
  expect(chart.querySelector('.recharts-line-curve')).toHaveAttribute("stroke", "hsl(var(--chart-1))");
  expect(chart.querySelector('.recharts-cartesian-grid line')).toHaveAttribute("stroke", "hsl(var(--chart-grid))");
  const tick = secondTick.closest("text")!;
  expect(tick).toHaveAttribute("fill", "hsl(var(--muted-foreground))");
  fireEvent.mouseMove(chart, { clientX: Number(tick.getAttribute("x")), clientY: 40 });
  const tooltip = await screen.findByRole("tooltip");
  expect(tooltip).toHaveClass("bg-popover", "text-popover-foreground");
  expect(within(tooltip).getByText(new Date(completedAt).toLocaleString("zh-CN"))).toBeVisible();
  expect(tooltip).toHaveTextContent("质量分: 100.0");
});

it("renders the TacticalRadarScope command bar with real stats in tactical theme", async () => {
  renderDashboard(
    {
      "/projects/stats": {
        total_projects: 12,
        active_projects: 3,
        total_tasks: 8,
        completed_tasks: 6,
        total_issues: 5,
        resolved_issues: 2,
        avg_quality_score: 88.4,
      },
    },
    "tactical",
  );
  expect(await screen.findByText("12")).toBeInTheDocument();
  const radar = screen.getByRole("img", { name: /radar/i });
  expect(radar).toBeVisible();
  const commandStrip = radar.closest("section");
  expect(commandStrip).not.toHaveClass("sl-panel");
  expect(commandStrip).toHaveClass("border-b");
});

it("renders DotMatrixNumber LED counters and arcade PRESS START CTA in arcade theme", async () => {
  const sfxSpy = vi.spyOn(themeSfx, "playThemeSfx").mockImplementation(() => {});
  renderDashboard(
    {
      "/projects/stats": {
        total_projects: 7,
        active_projects: 2,
        total_tasks: 4,
        completed_tasks: 3,
        total_issues: 1,
        resolved_issues: 1,
        avg_quality_score: 92.5,
      },
    },
    "arcade",
  );
  const kpiValue = await screen.findByText("7");
  expect(kpiValue).toHaveClass("sr-only");
  expect(kpiValue.parentElement?.querySelector("svg")).not.toBeNull();
  const startLink = screen.getByRole("link", { name: /PRESS START|按 START 开始/ });
  const commandStrip = startLink.closest("section");
  expect(commandStrip).not.toHaveClass("sl-panel");
  expect(commandStrip).toHaveClass("border-b");
  fireEvent.click(startLink);
  expect(sfxSpy).toHaveBeenCalledWith("arcade", "coin");
});
