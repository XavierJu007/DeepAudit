import { cleanup, render, screen, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import zhProjects from "@/i18n/locales/zh/projects";
import enProjects from "@/i18n/locales/en/projects";
import zhAgent from "@/i18n/locales/zh/agent";
import enAgent from "@/i18n/locales/en/agent";
import { api } from "@/shared/api/database";
import { apiClient } from "@/shared/api/serverClient";
import * as agents from "@/shared/api/agentTasks";
import { getProjectCodeStats, type ProjectCodeStats } from "@/shared/api/projects";
import type { Project } from "@/shared/types";
import ProjectDetail from "../ProjectDetail";
import Projects from "../Projects";
import { StageBaselineView } from "@/pages/AgentAudit/components/StageBaselineView";
import { task as agentTaskFixture } from "@/pages/AgentAudit/__tests__/fixtures";

vi.mock("@/shared/context/AuthContext", () => ({
  useAuth: () => ({ user: { id: "owner", role: "member" }, isAdmin: false }),
}));
vi.mock("@/components/audit/CreateTaskDialog", () => ({ default: () => null }));
vi.mock("@/components/audit/TerminalProgressDialog", () => ({ default: () => null }));

const SAMPLE_STATS: ProjectCodeStats = {
  available: true,
  total_lines: 12345,
  non_empty_lines: 9876,
  total_files: 42,
  frontend_lines: 3200,
  frontend_files: 14,
  backend_lines: 8100,
  backend_files: 22,
  other_lines: 1045,
  other_files: 6,
  by_language: [
    {
      language: "Java",
      files: 22,
      lines: 8100,
      non_empty_lines: 6500,
      frontend_lines: 0,
      backend_lines: 8100,
      other_lines: 0,
      percentage: 65.6,
    },
    {
      language: "TypeScript",
      files: 14,
      lines: 3200,
      non_empty_lines: 2560,
      frontend_lines: 3200,
      backend_lines: 0,
      other_lines: 0,
      percentage: 25.9,
    },
    {
      language: "YAML",
      files: 4,
      lines: 645,
      non_empty_lines: 516,
      frontend_lines: 0,
      backend_lines: 0,
      other_lines: 645,
      percentage: 5.2,
    },
    {
      language: "SQL",
      files: 2,
      lines: 400,
      non_empty_lines: 300,
      frontend_lines: 0,
      backend_lines: 400,
      other_lines: 0,
      percentage: 3.2,
    },
    {
      language: "Markdown",
      files: 1,
      lines: 50,
      non_empty_lines: 40,
      frontend_lines: 0,
      backend_lines: 0,
      other_lines: 50,
      percentage: 0.4,
    },
  ],
};

const baseProject: Project = {
  id: "proj-1",
  name: "Reporting Portal",
  owner_id: "owner",
  owner: { id: "owner", full_name: "Alex" },
  source_type: "zip",
  default_branch: "main",
  programming_languages: "[]",
  is_active: true,
  created_at: "2026-01-01",
  updated_at: "2026-01-01",
};

function extractPlaceholders(template: string): string[] {
  const matches = template.match(/\{\{[^}]+\}\}/g) ?? [];
  return [...new Set(matches)].sort();
}

beforeEach(async () => {
  await i18n.changeLanguage("zh");
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("v14.1 code stats API & locales", () => {
  it("calls /projects/{id}/code-stats with URL encoding", async () => {
    const getSpy = vi.spyOn(apiClient, "get").mockResolvedValue({ data: SAMPLE_STATS });
    const result = await getProjectCodeStats("proj/with space");
    expect(getSpy).toHaveBeenCalledWith("/projects/proj%2Fwith%20space/code-stats");
    expect(result).toEqual(SAMPLE_STATS);
  });

  it("maintains ZH/EN key and placeholder parity for projects and agent locales", () => {
    for (const [zh, en] of [
      [zhProjects, enProjects],
      [zhAgent, enAgent],
    ] as const) {
      const zhKeys = Object.keys(zh).sort();
      const enKeys = Object.keys(en).sort();
      expect(zhKeys).toEqual(enKeys);
      for (const key of zhKeys) {
        expect(extractPlaceholders(zh[key as keyof typeof zh])).toEqual(
          extractPlaceholders(en[key as keyof typeof en]),
        );
      }
    }
  });
});

describe("ProjectDetail code volume panel", () => {
  function mockDetailApis(codeStatsHandler: () => Promise<unknown>) {
    vi.spyOn(api, "getProjectById").mockResolvedValue(baseProject);
    vi.spyOn(api, "getAuditTasks").mockResolvedValue([]);
    vi.spyOn(agents, "getAgentTasks").mockResolvedValue([]);
    vi.spyOn(apiClient, "get").mockImplementation(async (path) => {
      if (path === "/projects/proj-1/code-stats") {
        return { data: await codeStatsHandler() };
      }
      return { data: [] };
    });
  }

  it("renders KPIs, 3-segment stacked bar, and language breakdown when available", async () => {
    mockDetailApis(async () => SAMPLE_STATS);
    render(
      <MemoryRouter
        initialEntries={["/projects/proj-1"]}
        future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
      >
        <Routes>
          <Route path="/projects/:id" element={<ProjectDetail />} />
        </Routes>
      </MemoryRouter>,
    );

    const panel = await screen.findByRole("region", { name: "代码量统计" });
    expect(panel).toHaveAttribute("data-code-stats-panel");
    const kpis = within(panel.querySelector("dl") as HTMLElement);
    expect(await kpis.findByText("12,345")).toBeVisible();
    expect(kpis.getByText("有效 9,876 行 · 42 个文件")).toBeVisible();
    expect(kpis.getByText("3,200")).toBeVisible();
    expect(kpis.getByText("8,100")).toBeVisible();
    expect(kpis.getByText("1,045")).toBeVisible();

    const bar = within(panel).getByRole("img", { name: /前后端与其他代码占比/ });
    expect(bar.querySelector('[data-segment="frontend"]')).not.toBeNull();
    expect(bar.querySelector('[data-segment="backend"]')).not.toBeNull();
    expect(bar.querySelector('[data-segment="other"]')).not.toBeNull();

    const table = within(panel).getByRole("table");
    expect(within(table).getByText("Java")).toBeVisible();
    expect(within(table).getByText("TypeScript")).toBeVisible();
    expect(within(table).getByText("YAML")).toBeVisible();
    expect(within(table).getByText("65.6%")).toBeVisible();
    expect(within(table).getByText("25.9%")).toBeVisible();
  });

  it("renders graceful empty state when unavailable", async () => {
    mockDetailApis(async () => ({ available: false, reason: "source_archive_missing" }));
    render(
      <MemoryRouter
        initialEntries={["/projects/proj-1"]}
        future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
      >
        <Routes>
          <Route path="/projects/:id" element={<ProjectDetail />} />
        </Routes>
      </MemoryRouter>,
    );

    const panel = await screen.findByRole("region", { name: "代码量统计" });
    expect(await within(panel).findByText("暂无代码量统计")).toBeVisible();
    expect(within(panel).getByText("source_archive_missing")).toBeVisible();
    expect(within(panel).queryByRole("table")).toBeNull();
  });

  it("degrades gracefully when the code-stats request fails", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    mockDetailApis(async () => {
      throw new Error("boom");
    });
    render(
      <MemoryRouter
        initialEntries={["/projects/proj-1"]}
        future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
      >
        <Routes>
          <Route path="/projects/:id" element={<ProjectDetail />} />
        </Routes>
      </MemoryRouter>,
    );

    const panel = await screen.findByRole("region", { name: "代码量统计" });
    expect(await within(panel).findByText("无法加载代码量统计。")).toBeVisible();
    expect(warnSpy).toHaveBeenCalled();
  });
});

describe("Projects card compact code volume summary", () => {
  it("shows compact mono summary only when code_stats.available is true", async () => {
    vi.spyOn(api, "getProjectsPage").mockResolvedValue({
      items: [
        { ...baseProject, id: "p-yes", name: "With Stats", code_stats: SAMPLE_STATS },
        { ...baseProject, id: "p-no", name: "Unavailable Stats", code_stats: { available: false } },
        { ...baseProject, id: "p-none", name: "Missing Stats", code_stats: null },
      ],
      total: 3,
    });

    const { container } = render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <Projects />
      </MemoryRouter>,
    );

    await screen.findByText("With Stats");
    const summaries = container.querySelectorAll("[data-project-code-stats]");
    expect(summaries).toHaveLength(1);
    expect(summaries[0]).toHaveTextContent("12,345 行 · 前端 3,200 / 后端 8,100");
  });

  it("formats compact summary in English locale", async () => {
    await i18n.changeLanguage("en");
    vi.spyOn(api, "getProjectsPage").mockResolvedValue({
      items: [{ ...baseProject, id: "p-en", name: "EN Project", code_stats: SAMPLE_STATS }],
      total: 1,
    });

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <Projects />
      </MemoryRouter>,
    );

    expect(await screen.findByText("12,345 lines · FE 3,200 / BE 8,100")).toBeVisible();
  });
});

describe("StageBaselineView code volume strip", () => {
  it("renders total, frontend, backend, files, and top 4 languages when available", () => {
    const taskWithStats = agentTaskFixture({
      attack_surface_summary: {
        code_stats: SAMPLE_STATS,
      },
    });

    render(<StageBaselineView task={taskWithStats} signals={[]} slices={[]} />);
    const strip = screen.getByRole("region", { name: "代码量" });
    expect(strip).toHaveAttribute("data-code-stats-strip");
    expect(strip).toHaveTextContent("12,345 行");
    expect(strip).toHaveTextContent("前端 3,200");
    expect(strip).toHaveTextContent("后端 8,100");
    expect(strip).toHaveTextContent("42 文件");
    expect(strip).toHaveTextContent("Java 65.6%");
    expect(strip).toHaveTextContent("TypeScript 25.9%");
    expect(strip).toHaveTextContent("YAML 5.2%");
    expect(strip).toHaveTextContent("SQL 3.2%");
    expect(strip).not.toHaveTextContent("Markdown");
  });

  it("omits strip when code_stats is absent or unavailable", () => {
    const { container, rerender } = render(
      <StageBaselineView task={agentTaskFixture({ attack_surface_summary: null })} signals={[]} slices={[]} />,
    );
    expect(container.querySelector("[data-code-stats-strip]")).toBeNull();

    rerender(
      <StageBaselineView
        task={agentTaskFixture({ attack_surface_summary: { code_stats: { available: false } } })}
        signals={[]}
        slices={[]}
      />,
    );
    expect(container.querySelector("[data-code-stats-strip]")).toBeNull();
  });
});
