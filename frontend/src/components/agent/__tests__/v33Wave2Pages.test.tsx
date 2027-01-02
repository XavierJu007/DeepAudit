import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AxiosError, AxiosHeaders } from "axios";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import { api } from "@/shared/api/database";
import { apiClient } from "@/shared/api/serverClient";
import * as agentTasksApi from "@/shared/api/agentTasks";
import * as promptsApi from "@/shared/api/prompts";
import * as rulesApi from "@/shared/api/rules";
import * as obsApi from "@/shared/api/observabilityLab";
import * as zipStorage from "@/shared/utils/zipStorage";
import type { AuditTask, Project } from "@/shared/types";
import Projects from "@/pages/Projects";
import ProjectDetail from "@/pages/ProjectDetail";
import AuditRules from "@/pages/AuditRules";
import RecycleBin from "@/pages/RecycleBin";
import Account from "@/pages/Account";
import BenchmarkLabPage from "@/pages/BenchmarkLab";
import TaskDetail from "@/pages/TaskDetail";
import AuditTasks from "@/pages/AuditTasks";
import { RoleModelRoutingCard } from "@/components/settings/RoleModelRoutingCard";
import CreateAgentTaskDialog from "@/components/agent/CreateAgentTaskDialog";
import TerminalProgressDialog from "@/components/audit/TerminalProgressDialog";
import FileSelectionDialog from "@/components/audit/FileSelectionDialog";

const toastSpies = vi.hoisted(() => ({
  success: vi.fn(),
  error: vi.fn(),
  warning: vi.fn(),
}));

const authMock = vi.hoisted(() => ({
  user: { id: "u-1", role: "admin", email: "admin@example.com", full_name: "Admin" },
  isAdmin: true,
  logout: vi.fn(),
  refreshUser: vi.fn().mockResolvedValue(undefined),
}));

vi.mock("sonner", () => ({ toast: toastSpies }));
vi.mock("@/shared/context/AuthContext", () => ({ useAuth: () => authMock }));

const routerFuture = { v7_startTransition: true, v7_relativeSplatPath: true };

function makeProject(overrides: Partial<Project> = {}): Project {
  return {
    id: "proj-1",
    name: "Alpha",
    owner_id: "u-1",
    source_type: "repository",
    repository_type: "github",
    repository_url: "https://github.com/org/alpha",
    default_branch: "main",
    programming_languages: "[]",
    is_active: true,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    current_user_role: "owner",
    ...overrides,
  };
}

function makeAxiosError(status: number, url: string, data: unknown, headers?: Record<string, string>) {
  return new AxiosError(
    `Request failed with status code ${status}`,
    "ERR_BAD_REQUEST",
    {
      url,
      headers: new AxiosHeaders({ Authorization: "Bearer super-secret-jwt-token", ...headers }),
      data: JSON.stringify(data),
    },
    undefined,
    {
      status,
      statusText: "Bad Request",
      headers: {},
      config: { headers: new AxiosHeaders() },
      data: { detail: "Validation failed" },
    },
  );
}

beforeEach(async () => {
  await i18n.changeLanguage("en-US");
  toastSpies.success.mockClear();
  toastSpies.error.mockClear();
  toastSpies.warning.mockClear();
  authMock.isAdmin = true;
  authMock.refreshUser.mockResolvedValue(undefined);
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("v33 Wave 2 URL scheme guards", () => {
  it("renders unsafe repository_url as plain text in Projects, ProjectDetail, and RecycleBin", async () => {
    const evil = makeProject({
      id: "evil-1",
      name: "EvilProj",
      repository_url: "javascript:alert(1)",
    });

    vi.spyOn(api, "getProjectsPage").mockResolvedValue({ items: [evil], total: 1 });
    const projectsView = render(
      <MemoryRouter future={routerFuture}>
        <Projects />
      </MemoryRouter>,
    );
    await screen.findByText("EvilProj");
    expect(projectsView.container.querySelector('a[href^="javascript:"]')).toBeNull();
    expect(screen.getByText("javascript:alert(1)")).toBeInTheDocument();
    projectsView.unmount();

    vi.spyOn(api, "getProjectById").mockResolvedValue(evil);
    vi.spyOn(api, "getAuditTasks").mockResolvedValue([]);
    vi.spyOn(agentTasksApi, "getAgentTasks").mockResolvedValue([]);
    vi.spyOn(apiClient, "get").mockResolvedValue({ data: { available: false } });
    const detailView = render(
      <MemoryRouter initialEntries={["/projects/evil-1"]} future={routerFuture}>
        <Routes>
          <Route path="/projects/:id" element={<ProjectDetail />} />
        </Routes>
      </MemoryRouter>,
    );
    await screen.findByRole("heading", { name: "EvilProj" });
    expect(detailView.container.querySelector('a[href^="javascript:"]')).toBeNull();
    detailView.unmount();

    vi.spyOn(api, "getDeletedProjects").mockResolvedValue([evil]);
    const binView = render(
      <MemoryRouter future={routerFuture}>
        <RecycleBin />
      </MemoryRouter>,
    );
    await screen.findByText("EvilProj");
    expect(binView.container.querySelector('a[href^="javascript:"]')).toBeNull();
    expect(screen.getByText("javascript:alert(1)")).toBeInTheDocument();
    binView.unmount();
  });

  it("renders unsafe reference_url as plain text in AuditRules", async () => {
    const user = userEvent.setup();
    vi.spyOn(rulesApi, "getRuleSets").mockResolvedValue({
      items: [
        {
          id: "rs-1",
          name: "Custom Rules",
          language: "all",
          rule_type: "security",
          severity_weights: {},
          sort_order: 0,
          is_system: false,
          is_default: false,
          is_active: true,
          rules_count: 1,
          enabled_rules_count: 1,
          created_at: "2026-01-01T00:00:00Z",
          updated_at: "2026-01-01T00:00:00Z",
          rules: [
            {
              id: "r-1",
              rule_set_id: "rs-1",
              rule_code: "SEC-001",
              name: "Bad Ref Rule",
              category: "security",
              severity: "high",
              reference_url: "javascript:alert(2)",
              enabled: true,
              sort_order: 0,
              created_at: "2026-01-01T00:00:00Z",
              updated_at: "2026-01-01T00:00:00Z",
            },
          ],
        },
      ],
      total: 1,
    });

    const { container } = render(
      <MemoryRouter future={routerFuture}>
        <AuditRules />
      </MemoryRouter>,
    );
    await user.click(await screen.findByText("Custom Rules"));
    expect(await screen.findByText("Bad Ref Rule")).toBeInTheDocument();
    expect(container.querySelector('a[href^="javascript:"]')).toBeNull();
    expect(screen.getByText("javascript:alert(2)")).toBeInTheDocument();
  });
});

describe("v33 Wave 2 Projects ZIP failure handling", () => {
  it("reports error instead of false success when create-project ZIP upload resolves success:false", async () => {
    const user = userEvent.setup();
    vi.spyOn(api, "getProjectsPage").mockResolvedValue({ items: [], total: 0 });
    vi.spyOn(api, "createProject").mockResolvedValue(
      makeProject({ id: "zip-1", name: "ZipProj", source_type: "zip", repository_url: undefined }),
    );
    vi.spyOn(zipStorage, "uploadZipFile").mockResolvedValue({
      success: false,
      message: "Archive corrupted",
    });

    render(
      <MemoryRouter future={routerFuture}>
        <Projects />
      </MemoryRouter>,
    );
    await screen.findByRole("button", { name: /New Project/i });
    await user.click(screen.getByRole("button", { name: /New Project/i }));
    await user.click(screen.getByRole("tab", { name: /Upload source/i }));

    await user.type(screen.getByLabelText(/Project name/i), "ZipProj");
    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement;
    const file = new File([new Uint8Array([80, 75, 3, 4])], "demo.zip", { type: "application/zip" });
    await user.upload(fileInput, file);
    toastSpies.success.mockClear();

    await user.click(screen.getByRole("button", { name: /Create project/i }));
    await waitFor(() => expect(zipStorage.uploadZipFile).toHaveBeenCalledWith("zip-1", file));
    expect(toastSpies.error).toHaveBeenCalled();
    expect(toastSpies.success).not.toHaveBeenCalled();
  });

  it("keeps edit dialog open and skips success toast when ZIP replacement fails", async () => {
    const user = userEvent.setup();
    const zipProj = makeProject({ id: "zip-2", name: "ZipEdit", source_type: "zip", repository_url: undefined });
    vi.spyOn(api, "getProjectsPage").mockResolvedValue({ items: [zipProj], total: 1 });
    vi.spyOn(api, "updateProject").mockResolvedValue(zipProj);
    vi.spyOn(zipStorage, "getZipFileInfo").mockResolvedValue({ has_file: false });
    vi.spyOn(zipStorage, "uploadZipFile").mockResolvedValue({
      success: false,
      message: "Disk full",
    });

    render(
      <MemoryRouter future={routerFuture}>
        <Projects />
      </MemoryRouter>,
    );
    await screen.findByText("ZipEdit");
    const editButtons = screen.getAllByRole("button").filter((btn) => btn.querySelector(".lucide-square-pen, .lucide-edit"));
    await user.click(editButtons[0]);
    const dialog = await screen.findByRole("dialog");
    const fileInput = dialog.querySelector('input[type="file"]') as HTMLInputElement;
    const file = new File([new Uint8Array([80, 75, 3, 4])], "new.zip", { type: "application/zip" });
    await user.upload(fileInput, file);
    toastSpies.success.mockClear();

    await user.click(within(dialog).getByRole("button", { name: /Save/i }));
    await waitFor(() => expect(zipStorage.uploadZipFile).toHaveBeenCalledWith("zip-2", file));
    expect(toastSpies.error).toHaveBeenCalled();
    expect(toastSpies.success).not.toHaveBeenCalled();
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });
});

describe("v33 Wave 2 ProjectDetail isolation, pagination, and issue errors", () => {
  it("paginates agent tasks beyond 20 and surfaces partial issue fetch failures", async () => {
    const user = userEvent.setup();
    const proj = makeProject({ id: "proj-page", name: "PagedProj" });
    vi.spyOn(api, "getProjectById").mockResolvedValue(proj);
    vi.spyOn(api, "getAuditTasks").mockResolvedValue([
      {
        id: "t-ok",
        project_id: "proj-page",
        task_type: "repository",
        status: "completed",
        created_by: "u-1",
        total_files: 1,
        scanned_files: 1,
        total_lines: 10,
        issues_count: 0,
        quality_score: 100,
        created_at: "2026-01-02T00:00:00Z",
      } as AuditTask,
      {
        id: "t-fail",
        project_id: "proj-page",
        task_type: "repository",
        status: "completed",
        created_by: "u-1",
        total_files: 1,
        scanned_files: 1,
        total_lines: 10,
        issues_count: 1,
        quality_score: 80,
        created_at: "2026-01-01T00:00:00Z",
      } as AuditTask,
    ]);

    const page1 = Array.from({ length: 100 }, (_, i) => ({
      id: `ag-${i}`,
      project_id: "proj-page",
      name: `Agent ${i}`,
      status: "failed",
      task_type: "agent_audit",
      findings_count: 0,
      quality_score: 90,
      created_at: "2026-01-01T00:00:00Z",
    })) as agentTasksApi.AgentTask[];
    const page2 = [
      {
        id: "ag-100",
        project_id: "proj-page",
        name: "Agent 100",
        status: "failed",
        task_type: "agent_audit",
        findings_count: 0,
        quality_score: 90,
        created_at: "2026-01-01T00:00:00Z",
      },
    ] as agentTasksApi.AgentTask[];

    const agentSpy = vi
      .spyOn(agentTasksApi, "getAgentTasks")
      .mockResolvedValueOnce(page1)
      .mockResolvedValueOnce(page2);

    vi.spyOn(apiClient, "get").mockImplementation(async (url) => {
      if (url === "/tasks/t-fail/issues") {
        throw new Error("boom");
      }
      if (url === "/tasks/t-ok/issues") {
        return { data: [] };
      }
      return { data: { available: false } };
    });

    vi.spyOn(console, "warn").mockImplementation(() => {});

    render(
      <MemoryRouter initialEntries={["/projects/proj-page"]} future={routerFuture}>
        <Routes>
          <Route path="/projects/:id" element={<ProjectDetail />} />
        </Routes>
      </MemoryRouter>,
    );

    await screen.findByRole("heading", { name: "PagedProj" });
    expect(agentSpy).toHaveBeenNthCalledWith(1, { project_id: "proj-page", skip: 0, limit: 100 });
    expect(agentSpy).toHaveBeenNthCalledWith(2, { project_id: "proj-page", skip: 100, limit: 100 });

    await user.click(screen.getByRole("tab", { name: "Issue management" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/Failed to load issues from 1 task/i);
    expect(screen.queryByText("No issues found")).toBeNull();
  });
});

describe("v33 Wave 2 BenchmarkLab v31_frontier backend contract", () => {
  it("renders all 6 cards from backend checks payload", async () => {
    vi.spyOn(obsApi, "getBenchmarkComparison").mockResolvedValue({
      groups: [],
      total_tasks_analyzed: 0,
    });
    vi.spyOn(obsApi, "getBenchmarkLabRuns").mockResolvedValue({
      running: false,
      runs: [
        {
          run_id: "run-backend-v31",
          created_at: "2026-12-31T04:00:00Z",
          status: "passed",
          duration_ms: 900,
          call_chain: {
            total_cases: 10,
            vulnerable_cases: 5,
            negative_controls: 5,
            tp: 5,
            fn: 0,
            tn: 5,
            fp: 0,
            recall: 1,
            precision: 1,
            guard_precision: 1,
            runtime_seconds: 0.9,
            per_language: {},
            failed_cases: [],
          },
          smoke_checks: [],
          summary: { passed_checks: 10, total_checks: 10, smoke_passed: 0, smoke_total: 0, all_passed: true },
          v31_frontier: {
            version: "v31.0",
            passed: true,
            checks: {
              field_sensitive_taint: { passed: true, positive_hit: true, sibling_negative_control_clean: true },
              virtual_dispatch_di: { passed: true, hits: 4, total: 4, recall: 1 },
              closure_async_taint: { passed: true, hits: 3, total: 3, recall: 1 },
              symbolic_prover: {
                passed: true,
                compound_bypass_status: "sat",
                compound_bypass_witness_found: true,
                anchored_allowlist_status: "unsat",
                unsat_core_size: 2,
                accuracy: 1,
              },
              redos_prover: {
                passed: true,
                verified: true,
                catastrophic: true,
                growth_ratio: 12.5,
                timings_ms: [1, 15, 220],
              },
              incremental_index: {
                passed: true,
                total_files: 8,
                reused_files: 8,
                reparsed_files: 0,
                cold_elapsed_ms: 100,
                warm_elapsed_ms: 20,
                hit_ratio: 1,
                speedup: 5.0,
              },
            },
          },
        } as obsApi.OfflineBenchmarkRun,
      ],
    });

    const { container } = render(<BenchmarkLabPage />);
    const section = await waitFor(() => {
      const el = container.querySelector("[data-v31-frontier]");
      expect(el).toBeInTheDocument();
      return el as HTMLElement;
    });
    expect(section.querySelectorAll("[data-v31-frontier-card]")).toHaveLength(6);
    expect(within(section).getByText("4/4 cases")).toBeInTheDocument();
    expect(within(section).getByText("3/3 cases")).toBeInTheDocument();
    expect(within(section).getByText("5.0×")).toBeInTheDocument();
    expect(within(section).getByText(/bypass=sat/)).toBeInTheDocument();
    expect(within(section).getByText(/catastrophic=true/)).toBeInTheDocument();
  });
});

describe("v33 Wave 2 TaskDetail malformed JSON resilience & AuditTasks pagination", () => {
  it("renders TaskDetail without crashing on malformed exclude_patterns, scan_config, and programming_languages", async () => {
    const user = userEvent.setup();
    vi.spyOn(api, "getAuditTaskById").mockResolvedValue({
      id: "task-bad-json",
      project_id: "proj-1",
      task_type: "repository",
      status: "completed",
      created_by: "u-1",
      exclude_patterns: "{bad",
      scan_config: "{not-json",
      total_files: 1,
      scanned_files: 1,
      total_lines: 10,
      issues_count: 0,
      quality_score: 100,
      created_at: "2026-01-01T00:00:00Z",
      project: makeProject({ programming_languages: "not-an-array" }),
    } as AuditTask);
    vi.spyOn(api, "getAuditIssues").mockResolvedValue([]);
    vi.spyOn(api, "getAuditTasks").mockResolvedValue([]);

    render(
      <MemoryRouter initialEntries={["/tasks/task-bad-json"]} future={routerFuture}>
        <Routes>
          <Route path="/tasks/:id" element={<TaskDetail />} />
        </Routes>
      </MemoryRouter>,
    );

    const toggle = await screen.findByRole("button", { name: /Scan settings/i });
    await user.click(toggle);
    expect(await screen.findByText("{not-json")).toBeInTheDocument();
  });

  it("paginates getAgentTasks and export getAgentFindings in AuditTasks", async () => {
    const user = userEvent.setup();
    const firstPage = Array.from({ length: 100 }, (_, i) => ({
      id: `at-${i}`,
      name: `Task ${i}`,
      project_id: "p-1",
      status: "completed",
      task_type: "agent_audit",
      findings_count: i === 0 ? 501 : 0,
      quality_score: 90,
      created_at: "2026-01-01T00:00:00Z",
    })) as agentTasksApi.AgentTask[];
    const secondPage = [
      {
        id: "at-100",
        name: "Task 100",
        project_id: "p-1",
        status: "completed",
        task_type: "agent_audit",
        findings_count: 0,
        quality_score: 90,
        created_at: "2026-01-01T00:00:00Z",
      },
    ] as agentTasksApi.AgentTask[];

    vi.spyOn(api, "getAuditTasks").mockResolvedValue([]);
    const tasksSpy = vi
      .spyOn(agentTasksApi, "getAgentTasks")
      .mockResolvedValueOnce(firstPage)
      .mockResolvedValueOnce(secondPage);
    const findingsSpy = vi
      .spyOn(agentTasksApi, "getAgentFindings")
      .mockResolvedValueOnce(Array.from({ length: 500 }, (_, i) => ({ id: `f-${i}`, task_id: "at-0" })) as agentTasksApi.AgentFinding[])
      .mockResolvedValueOnce([{ id: "f-500", task_id: "at-0" }] as agentTasksApi.AgentFinding[]);

    render(
      <MemoryRouter future={routerFuture}>
        <AuditTasks />
      </MemoryRouter>,
    );

    await screen.findByText("Task 100");
    expect(tasksSpy).toHaveBeenNthCalledWith(1, { skip: 0, limit: 100 });
    expect(tasksSpy).toHaveBeenNthCalledWith(2, { skip: 100, limit: 100 });

    const exportBtns = screen.getAllByRole("button", { name: /Export Report/i });
    await user.click(exportBtns[0]);
    await waitFor(() => expect(findingsSpy).toHaveBeenCalledTimes(2));
    expect(findingsSpy).toHaveBeenNthCalledWith(1, "at-0", { skip: 0, limit: 500 });
    expect(findingsSpy).toHaveBeenNthCalledWith(2, "at-0", { skip: 500, limit: 500 });
  });
});

describe("v33 Wave 2 Account & RecycleBin log redaction", () => {
  it("never logs raw AxiosError containing JWT or plaintext password", async () => {
    const user = userEvent.setup();
    const consoleSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    vi.spyOn(apiClient, "put").mockRejectedValue(
      makeAxiosError(422, "/users/me", { password: "PlaintextPassword123!" }),
    );

    render(
      <MemoryRouter future={routerFuture}>
        <Account />
      </MemoryRouter>,
    );
    await screen.findByLabelText(/New password/i);
    await user.type(screen.getByLabelText(/New password/i), "PlaintextPassword123!");
    await user.type(screen.getByLabelText(/Confirm password/i), "PlaintextPassword123!");
    await user.click(screen.getByRole("button", { name: /Update password/i }));

    await waitFor(() => expect(consoleSpy).toHaveBeenCalled());
    const serialized = JSON.stringify(consoleSpy.mock.calls);
    expect(serialized).not.toContain("super-secret-jwt-token");
    expect(serialized).not.toContain("PlaintextPassword123!");
    expect(serialized).toContain("422");

    consoleSpy.mockClear();
    vi.spyOn(api, "getDeletedProjects").mockRejectedValue(makeAxiosError(500, "/projects/deleted", {}));
    render(
      <MemoryRouter future={routerFuture}>
        <RecycleBin />
      </MemoryRouter>,
    );
    await waitFor(() => expect(consoleSpy).toHaveBeenCalled());
    expect(JSON.stringify(consoleSpy.mock.calls)).not.toContain("super-secret-jwt-token");
  });
});

describe("v33 Wave 2 RoleModelRoutingCard refreshKey sync", () => {
  it("refetches /config/me when refreshKey increments", async () => {
    const cfgSpy = vi
      .spyOn(api, "getUserConfig")
      .mockResolvedValueOnce({
        llmConfig: { llmProvider: "openai", llmModel: "gpt-old" },
      } as ReturnType<typeof api.getUserConfig> extends Promise<infer T> ? T : never)
      .mockResolvedValueOnce({
        llmConfig: { llmProvider: "anthropic", llmModel: "claude-new" },
      } as ReturnType<typeof api.getUserConfig> extends Promise<infer T> ? T : never);
    vi.spyOn(api, "getLLMProviders").mockResolvedValue({ providers: [] });

    const { rerender } = render(<RoleModelRoutingCard refreshKey={0} />);
    await waitFor(() => expect(cfgSpy).toHaveBeenCalledTimes(1));

    rerender(<RoleModelRoutingCard refreshKey={1} />);
    await waitFor(() => expect(cfgSpy).toHaveBeenCalledTimes(2));
  });
});

describe("v33 Wave 2 agent & audit dialogs", () => {
  it("clears stagingUrl, allowPrivateStaging, and staging_credentials when switching projects in CreateAgentTaskDialog", async () => {
    const user = userEvent.setup();
    const p1 = makeProject({ id: "p-1", name: "ProjOne" });
    const p2 = makeProject({ id: "p-2", name: "ProjTwo" });
    vi.spyOn(api, "getAllProjects").mockResolvedValue([p1, p2]);
    vi.spyOn(api, "getProjectBranches").mockResolvedValue({ branches: ["main"], default_branch: "main" });
    vi.spyOn(promptsApi, "getPromptTemplates").mockResolvedValue({ items: [], total: 0 });
    const createSpy = vi.fn().mockResolvedValue({ id: "created-1" });

    render(
      <MemoryRouter future={routerFuture}>
        <CreateAgentTaskDialog
          open
          onOpenChange={vi.fn()}
          createStaticTask={createSpy}
          initialProjectId="p-1"
        />
      </MemoryRouter>,
    );

    await waitFor(() =>
      expect(screen.getByRole("combobox", { name: /^Project$/i })).toBeEnabled(),
    );

    const details = await waitFor(() => {
      const el = document.querySelector("[data-live-verification-section]") as HTMLDetailsElement | null;
      expect(el).toBeInTheDocument();
      return el as HTMLDetailsElement;
    });
    details.open = true;

    await user.click(screen.getByRole("combobox", { name: /Verification mode/i }));
    await user.click(await screen.findByRole("option", { name: /External Staging URL/i }));

    const urlInput = await screen.findByLabelText(/Staging base URL/i);
    await user.type(urlInput, "https://staging-a.example.com");
    await user.click(screen.getByRole("button", { name: /Add credential/i }));
    const keyInput = screen.getByLabelText(/Key \(e\.g\. Cookie/i);
    const valInput = screen.getByLabelText(/Secret value 1/i);
    await user.type(keyInput, "X-Token");
    await user.type(valInput, "secret-a");

    // Switch project to ProjTwo
    await user.click(screen.getByRole("combobox", { name: /^Project$/i }));
    await user.click(await screen.findByRole("option", { name: "ProjTwo" }));

    // Re-open external staging to confirm fields cleared
    await user.click(screen.getByRole("combobox", { name: /Verification mode/i }));
    await user.click(await screen.findByRole("option", { name: /External Staging URL/i }));
    expect(await screen.findByLabelText(/Staging base URL/i)).toHaveValue("");
    expect(screen.queryByLabelText(/Key \(e\.g\. Cookie/i)).toBeNull();
  });

  it("stops polling immediately after cancel and prevents overlapping ticks in TerminalProgressDialog", async () => {
    vi.useFakeTimers();
    vi.spyOn(window, "confirm").mockReturnValue(true);
    let resolvePoll!: () => void;
    const getTaskSpy = vi
      .spyOn(api, "getAuditTaskById")
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolvePoll = () =>
              resolve({
                id: "t-poll",
                project_id: "p-1",
                task_type: "repository",
                status: "running",
                scanned_files: 1,
                total_files: 10,
                total_lines: 20,
                issues_count: 0,
                quality_score: 90,
                created_at: "2026-01-01T00:00:00Z",
              } as AuditTask);
          }),
      );
    const cancelSpy = vi.spyOn(api, "cancelAuditTask").mockResolvedValue(undefined as never);

    render(<TerminalProgressDialog open onOpenChange={vi.fn()} taskId="t-poll" taskType="repository" />);

    // First poll started and is still pending; advance 5s — must NOT overlap a second request
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(getTaskSpy).toHaveBeenCalledTimes(1);

    // Resolve first poll
    await act(async () => {
      resolvePoll();
      await Promise.resolve();
    });

    // Click cancel button
    const cancelBtn = screen.getByRole("button", { name: /Cancel task/i });
    await act(async () => {
      cancelBtn.click();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(cancelSpy).toHaveBeenCalledWith("t-poll");

    // Advance 10s — polling must stay stopped
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10000);
    });
    expect(getTaskSpy).toHaveBeenCalledTimes(1);
  });

  it("stabilizes excludePatterns fetches and uses Radix indeterminate checkbox without bg-background0", async () => {
    const user = userEvent.setup();
    const filesSpy = vi.spyOn(api, "getProjectFiles").mockResolvedValue([
      { path: "src/a.ts", size: 10 },
      { path: "src/b.ts", size: 20 },
    ]);

    const { rerender } = render(
      <FileSelectionDialog
        open
        onOpenChange={vi.fn()}
        projectId="proj-files"
        excludePatterns={["node_modules/**"]}
        onConfirm={vi.fn()}
      />,
    );

    await screen.findByText("a.ts");
    expect(filesSpy).toHaveBeenCalledTimes(1);

    // Uncheck one file in src/ -> folder checkbox becomes indeterminate ("mixed")
    const checkboxes = screen.getAllByRole("checkbox");
    await user.click(checkboxes[1]);
    expect(checkboxes[0]).toHaveAttribute("data-state", "indeterminate");
    expect(checkboxes[0]).toHaveAttribute("aria-checked", "mixed");
    expect(checkboxes[0].className).not.toContain("bg-background0");

    // Re-render with a fresh array instance containing identical patterns
    rerender(
      <FileSelectionDialog
        open
        onOpenChange={vi.fn()}
        projectId="proj-files"
        excludePatterns={["node_modules/**"]}
        onConfirm={vi.fn()}
      />,
    );
    await act(async () => {
      await Promise.resolve();
    });
    expect(filesSpy).toHaveBeenCalledTimes(1);
    expect(screen.getAllByRole("checkbox")[0]).toHaveAttribute("data-state", "indeterminate");
  });
});
