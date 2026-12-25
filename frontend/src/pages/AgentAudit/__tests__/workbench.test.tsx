import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Suspense } from "react";
import { MemoryRouter, Route, Routes, useRoutes } from "react-router-dom";
import routes from "@/app/routes";
import i18n from "@/i18n";
import * as api from "@/shared/api/agentTasks";
import { api as projects } from "@/shared/api/database";
import type { Project } from "@/shared/types";
import { SessionExpiredError } from "@/shared/api/serverClient";
import { finding, task, treeNodes } from "./fixtures";
import AgentAuditPage from "../index";
import { useAgentAuditState } from "../hooks/useAgentAuditState";
import { MAX_TRACE_ROWS } from "../trace";
import { EvidenceChainViewer } from "../components/FindingsPanel";
import { elapsedTime, findingGroup, isV2Task, locationLabel, orderedEvidence, percent, severityLabels, statusLabels, tierLabel, verdictLabel } from "../workbench";

async function selectOption(user: ReturnType<typeof userEvent.setup>, combobox: HTMLElement, optionName: string) {
  await user.click(combobox);
  await user.click(await screen.findByRole("option", { name: optionName }));
}

vi.mock("@/shared/context/AuthContext", () => ({ useAuth: () => ({ user: { id: "me", role: "member" } }) }));
vi.mock("@/shared/api/database", () => ({ api: { getProjectById: vi.fn() } }));
const project: Project = {
  id: "project", name: "Code", source_type: "repository", is_active: true, owner_id: "owner",
  default_branch: "main", programming_languages: "[]", created_at: "", updated_at: "", current_user_role: "member",
};

vi.mock("@/shared/api/agentTasks", async importOriginal => ({
  ...await importOriginal<typeof api>(),
  getAgentTask: vi.fn(), getAgentFindings: vi.fn(), getAgentTree: vi.fn(), getAgentSlices: vi.fn(),
  getAgentBlackboard: vi.fn(), getAgentSignals: vi.fn(), getAgentEvents: vi.fn(), listAgentEvents: vi.fn(), updateAgentFinding: vi.fn(),
  streamAgentEvents: vi.fn(), resumeAgentTask: vi.fn(),
}));
const originalMatchMedia = window.matchMedia;
afterEach(() => {
  cleanup();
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

describe("audit presentation", () => {
  it("treats unversioned records as historical, including previously verified findings", () => {
    expect(isV2Task({})).toBe(false);
    expect(isV2Task(task({ engine_version: "v1" }))).toBe(false);
    expect(isV2Task(task())).toBe(true);
    expect(findingGroup(finding({ is_verified: true }), true)).toBe("confirmed");
    expect(findingGroup(finding({ is_verified: true }), false)).toBe("review");
    expect(tierLabel(undefined, true)).toBe("Legacy v1");
  });

  it("requires both a confirmed tier and a positive Critic verdict", () => {
    for (const tier of ["tier_a_poc", "tier_b_script", "tier_c_static"] as const) {
      for (const verdict of ["accepted", "downgraded"] as const) {
        expect(findingGroup(finding({ verification_tier: tier, critic_verdict: verdict }), false)).toBe("confirmed");
      }
      expect(findingGroup(finding({ verification_tier: tier, critic_verdict: null }), false)).toBe("review");
      expect(findingGroup(finding({ verification_tier: tier, critic_verdict: "rejected_fp" }), false)).toBe("rejected");
    }
    expect(tierLabel("tier_b_script")).toContain("Tier B");
    expect(tierLabel("unverified")).toBe("待验证");
    expect(verdictLabel("rejected_fp")).toBe("拦截误报");
    expect(verdictLabel(null)).toBe("待审查");
    expect(percent(0, 0)).toBeNull();
    expect(percent(11, 10)).toBe(100);
    expect(percent(1, 4)).toBe(25);
    expect(elapsedTime(task(), 0)).toBe("1m 5s");
    expect(elapsedTime(task({ started_at: null }), 0)).toBe("—");
  });

  it("orders cross-file evidence without mutating it and expands escaped, numbered source", async () => {
    const steps = [
      { step: 2, role: "sink", file_path: "b.ts", line_start: 12, line_end: 13, code_snippet: "const text = '<input>';\nreturn text;" },
      { step: 1, role: "source", file_path: "a.ts", line_start: 2, line_end: 2, symbol: "name", explanation: "传入字段" },
    ];
    expect(orderedEvidence(steps).map(item => item.step)).toEqual([1, 2]);
    expect(steps[0].step).toBe(2);
    expect(locationLabel(null)).toBe("");
    expect(locationLabel("a.ts", 2, 2)).toBe("a.ts:2");
    render(<EvidenceChainViewer steps={steps} />);
    const entries = screen.getAllByRole("listitem");
    expect(entries[0]).toHaveTextContent("Source");
    expect(entries[1]).toHaveTextContent("b.ts:12-13");
    const summary = screen.getByText("查看代码");
    await userEvent.click(summary);
    expect(summary.parentElement).toHaveAttribute("open");
    expect(within(entries[1]).getByText("13")).toBeVisible();
    expect(entries[1].querySelector("input")).toBeNull();
  });

  it("adds only the unsampled part of an active run and freezes the clock while paused", () => {
    const resumed = task({ status: "running", completed_at: null, active_duration_ms: 65_750,
      run_started_at: "2026-01-03T00:00:00Z" });
    const start = Date.parse(resumed.run_started_at!);
    expect(elapsedTime(resumed, start - 1000)).toBe("1m 5s");
    expect(elapsedTime(resumed, start + 2500)).toBe("1m 8s");
    const sampled = { ...resumed, active_duration_ms: 68_250, run_started_at: new Date(start + 2500).toISOString() };
    expect(elapsedTime(sampled, start + 3250)).toBe("1m 9s");
    for (const status of ["paused", "cancelled", "completed", "failed"]) {
      expect(elapsedTime({ ...sampled, status }, start + 86_400_000)).toBe("1m 8s");
    }
    expect(elapsedTime(task({ active_duration_ms: 0 }), start)).toBe("0s");
    expect(elapsedTime(task({ engine_version: "v1", active_duration_ms: null }), start)).toBe("1m 5s");
  });
});

const renderTask = () => render(<MemoryRouter initialEntries={["/agent-audit/task?view=debug"]} future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
  <Routes><Route path="/agent-audit/:taskId" element={<AgentAuditPage />} /></Routes>
</MemoryRouter>);

function recorded(sequence: number, message: string, fields: Partial<api.AgentEvent> = {}): api.AgentEvent {
  return { id: String(sequence), task_id: "task", event_type: "info", phase: null, sequence, message,
    tool_name: null, tool_duration_ms: null, finding_id: null, timestamp: "2026-01-01T00:00:00Z", ...fields };
}

describe("workbench route", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.mocked(projects.getProjectById).mockResolvedValue(project);
    vi.mocked(api.getAgentTask).mockResolvedValue(task());
    vi.mocked(api.getAgentFindings).mockResolvedValue([finding({ is_verified: true })]);
    vi.mocked(api.getAgentEvents).mockResolvedValue([]);
    vi.mocked(api.getAgentTree).mockResolvedValue({
      task_id: "task", root_agent_id: "one", total_agents: 1, running_agents: 0,
      completed_agents: 1, failed_agents: 0, total_findings: 1,
      nodes: treeNodes([{ agent_id: "one", agent_name: "Review Agent", role: "critic", slice_id: "slice" }]),
    });
    vi.mocked(api.getAgentSlices).mockResolvedValue([]);
    vi.mocked(api.getAgentSignals).mockResolvedValue([]);
    vi.mocked(api.getAgentBlackboard).mockResolvedValue([]);
  });

  it.each(["viewer", "unavailable"])("keeps a failed audit readable without mutation controls for %s", async access => {
    vi.mocked(projects.getProjectById).mockResolvedValue(access === "viewer" ? { ...project, current_user_role: "viewer" } : null);
    vi.mocked(api.getAgentTask).mockResolvedValue(task({ status: "failed" }));
    renderTask();
    await userEvent.click(await screen.findByRole("tab", { name: "漏洞与证据链" }));
    expect(await screen.findByText("校验缺失")).toBeVisible();
    expect(projects.getProjectById).toHaveBeenCalledWith("project");
    expect(screen.queryByRole("button", { name: "断点续跑" })).toBeNull();
    expect(screen.queryByRole("button", { name: "确认漏洞" })).toBeNull();
  });

  it.each([
    ["member", "me", true], ["member", "other", false], ["member", null, false],
    ["viewer", "me", false], ["admin", "other", true],
  ] as const)("gates stopping a running task for %s, creator=%s", async (role, created_by, allowed) => {
    vi.mocked(projects.getProjectById).mockResolvedValue({ ...project, current_user_role: role });
    const running = { ...task({ status: "running" }), created_by };
    vi.mocked(api.getAgentTask).mockResolvedValue(running);
    vi.mocked(api.streamAgentEvents).mockImplementation(async function* (_id, _after, signal, onOpen) {
      onOpen?.();
      await new Promise(resolve => signal?.addEventListener("abort", resolve, { once: true }));
    });
    renderTask();
    await screen.findByText("实时连接");
    expect(!!screen.queryByRole("button", { name: "停止任务" })).toBe(allowed);
  });

  it.each(["/", "/agent-audit", "/agent-audit/task?view=debug"])("loads the matching audit page at %s", async path => {
    function AppRoutes() { return useRoutes(routes); }
    render(<MemoryRouter initialEntries={[path]} future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <Suspense fallback={null}><AppRoutes /></Suspense>
    </MemoryRouter>);
    if (path.includes("/task")) expect(await screen.findByRole("tab", { name: "实时执行流" })).toBeVisible();
    else expect(await screen.findByRole("button", { name: /发起安全审计|Start Security Audit/ })).toBeVisible();
  });

  it("renders the Optical Launchpad immediately and supports CTA and quick-command interactions", async () => {
    const { SplashScreen } = await import("../components/SplashScreen");
    const onComplete = vi.fn();
    const user = userEvent.setup();
    render(
      <MemoryRouter initialEntries={["/agent-audit"]} future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <Routes>
          <Route path="/agent-audit" element={<SplashScreen onComplete={onComplete} />} />
          <Route path="/audit-tasks" element={<div>Audit History Route</div>} />
        </Routes>
      </MemoryRouter>,
    );

    const startBtn = screen.getByRole("button", { name: /发起安全审计|Start Security Audit/ });
    expect(startBtn).toBeVisible();
    await user.click(startBtn);
    expect(onComplete).toHaveBeenCalledTimes(1);

    const cmdInput = screen.getByRole("textbox");
    await user.type(cmdInput, "help{enter}");
    expect(screen.getByText(/Available commands:/)).toBeVisible();

    await user.type(cmdInput, "unknown-cmd{enter}");
    expect(screen.getByText(/Command not found: unknown-cmd/)).toBeVisible();

    await user.type(cmdInput, "clear{enter}");
    expect(screen.queryByText(/Available commands:/)).toBeNull();

    await user.type(cmdInput, "scan{enter}");
    expect(onComplete).toHaveBeenCalledTimes(2);

    await user.type(cmdInput, "recent{enter}");
    expect(await screen.findByText("Audit History Route")).toBeVisible();
  });

  it("renders TacticalRadarScope framing on the Launchpad in tactical theme", async () => {
    stubMatchMedia();
    const { ThemeProvider } = await import("next-themes");
    const { THEMES } = await import("@/shared/config/themes");
    const { SplashScreen } = await import("../components/SplashScreen");
    render(
      <ThemeProvider attribute="data-theme" forcedTheme="tactical" enableSystem={false} themes={[...THEMES]}>
        <MemoryRouter initialEntries={["/agent-audit"]} future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
          <SplashScreen onComplete={vi.fn()} />
        </MemoryRouter>
      </ThemeProvider>,
    );
    expect(screen.getByRole("img", { name: /radar/i })).toBeVisible();
    expect(screen.getByText(/OBSIDIAN \/\/ READY|曜石引擎 \/\/ 就绪/)).toBeVisible();
    expect(screen.getByLabelText("ShadowLens Optical Launchpad")).toHaveClass("sl-panel");
  });

  it("renders arcade PRESS START prompt and triggers coin SFX on start in arcade theme", async () => {
    stubMatchMedia();
    const { ThemeProvider } = await import("next-themes");
    const { THEMES } = await import("@/shared/config/themes");
    const themeSfx = await import("@/shared/audio/themeSfx");
    const sfxSpy = vi.spyOn(themeSfx, "playThemeSfx").mockImplementation(() => {});
    const { SplashScreen } = await import("../components/SplashScreen");
    const onComplete = vi.fn();
    try {
      render(
        <ThemeProvider attribute="data-theme" forcedTheme="arcade" enableSystem={false} themes={[...THEMES]}>
          <MemoryRouter initialEntries={["/agent-audit"]} future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
            <SplashScreen onComplete={onComplete} />
          </MemoryRouter>
        </ThemeProvider>,
      );
      const blinkPrompt = screen.getByText(/PRESS START|按 START 开始/);
      expect(blinkPrompt).toHaveClass("sl-arcade-blink");
      await userEvent.click(screen.getByRole("button", { name: /发起安全审计|Start Security Audit/ }));
      expect(sfxSpy).toHaveBeenCalledWith("arcade", "coin");
      expect(onComplete).toHaveBeenCalledTimes(1);
    } finally {
      sfxSpy.mockRestore();
    }
  });

  it("shows the rerun label on a superseded tree node", async () => {
    vi.mocked(api.getAgentTree).mockResolvedValue({
      task_id: "task", root_agent_id: "old", total_agents: 1, running_agents: 0, completed_agents: 0,
      failed_agents: 0, total_findings: 0, nodes: treeNodes([{ agent_id: "old", agent_name: "Hunter", status: "superseded" }]),
    });
    renderTask();
    expect(within(await screen.findByRole("button", { name: /Hunter.*已重跑/ })).getByText("已重跑")).toBeVisible();
  });

  it.each([
    [null, "标准引擎 / 全仓深扫"],
    [["src/a.ts", "src/b.ts"], "标准引擎 / 定向深扫 (2 文件)"],
  ] as const)("shows the v2 review scope for %j", async (files, label) => {
    vi.mocked(api.getAgentTask).mockResolvedValue(task({ audit_profile: "quick", target_files: files && [...files] }));
    renderTask();
    expect(await screen.findByText(label)).toBeVisible();
  });

  it.each(["completed", "running", "failed"])("renders historical %s findings, tree and events read-only without querying v2 collections", async status => {
    vi.mocked(api.getAgentTask).mockResolvedValue(task({ engine_version: "v1", status }));
    vi.mocked(api.getAgentEvents).mockResolvedValue([{
      id: "history", task_id: "task", event_type: "phase_start", phase: null, sequence: 1, message: "历史执行事件",
      metadata: { agent_name: "Review Agent" }, tool_name: null, tool_duration_ms: null, finding_id: null, timestamp: "2026-01-01T00:00:00Z",
    }, recorded(2, "其他 Agent 的记录", { agent_id: "two" })]);
    renderTask();
    expect(await screen.findByText("历史 v1 记录 (只读)")).toBeVisible();
    expect(screen.getByRole("tab", { name: "实时执行流" })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByText("历史回放")).toBeVisible();
    expect(screen.queryByRole("button", { name: "停止任务" })).toBeNull();
    await userEvent.click(screen.getByRole("tab", { name: "漏洞与证据链" }));
    expect(await screen.findByText("校验缺失")).toBeVisible();
    expect(screen.queryByRole("button", { name: "确认漏洞" })).toBeNull();
    expect(screen.queryByRole("tab", { name: "审计切片" })).toBeNull();
    expect(screen.queryByRole("tab", { name: "攻击面与安全黑板" })).toBeNull();
    expect(screen.queryByRole("tab", { name: "SAST 信号消化池" })).toBeNull();
    expect(api.getAgentSlices).not.toHaveBeenCalled();
    expect(api.getAgentBlackboard).not.toHaveBeenCalled();
    expect(api.getAgentSignals).not.toHaveBeenCalled();
    expect(api.streamAgentEvents).not.toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: "断点续跑" })).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: /Review Agent/ }));
    expect(screen.getByRole("tab", { name: "实时执行流" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByLabelText("按 Agent 筛选")).toHaveTextContent("Review Agent");
    expect(screen.getByText("历史执行事件")).toBeVisible();
    expect(screen.getByRole("heading", { name: "Agent 详情" })).toBeVisible();
    expect(screen.queryByText("其他 Agent 的记录")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "返回" }));
    expect(screen.getByRole("heading", { name: "Agent 执行树" })).toBeVisible();
    expect(screen.getByLabelText("按 Agent 筛选")).toHaveTextContent("全部 Agent");
    expect(screen.getByText("其他 Agent 的记录")).toBeVisible();
    await selectOption(userEvent.setup(), screen.getByLabelText("按 Agent 筛选"), "two");
    expect(screen.getByRole("heading", { name: "Agent 详情" })).toBeVisible();
    expect(screen.queryByText("历史执行事件")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "清除筛选" }));
    expect(screen.getByLabelText("按 Agent 筛选")).toHaveTextContent("全部 Agent");
  });

  it.each(["failed", "cancelled", "paused", "completed"])("offers checkpoint resume for an incomplete v2 %s task", async status => {
    vi.mocked(api.getAgentTask).mockResolvedValue(task({ status, slices_completed: status === "completed" ? 0 : 4 }));
    renderTask();
    expect(await screen.findByRole("button", { name: "断点续跑" })).toBeEnabled();
  });

  it("offers resume after a failed slice on a partially completed task", async () => {
    vi.mocked(api.getAgentSlices).mockResolvedValue([{
      id: "s", task_id: "task", slice_key: "s", slice_type: "entrypoint_module", title: "Slice", priority: "P1",
      target_files: [], entry_points: [], signal_ids: [], status: "failed", assigned_agent_id: null,
      findings_count: 0, duration_ms: 0,
    }]);
    renderTask();
    expect(await screen.findByRole("button", { name: "断点续跑" })).toBeEnabled();
  });

  it("returns from history to live at the last durable sequence after a manual resume", async () => {
    vi.mocked(api.getAgentTask).mockResolvedValue(task({ status: "failed" }));
    vi.mocked(api.getAgentEvents).mockResolvedValueOnce([recorded(9, "原有记录")]).mockResolvedValue([]);
    vi.mocked(api.resumeAgentTask).mockImplementation(async () => {
      vi.mocked(api.getAgentTask).mockResolvedValue(task({ status: "running", completed_at: null }));
      return { message: "ok", task_id: "task" };
    });
    vi.mocked(api.streamAgentEvents).mockImplementation(async function* (_id, _cursor, signal, onOpen) {
      onOpen?.();
      yield recorded(9, "原有记录");
      yield recorded(10, "恢复后的记录");
      await new Promise(resolve => signal?.addEventListener("abort", resolve, { once: true }));
    });
    renderTask();
    expect(await screen.findByText("原有记录")).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "断点续跑" }));
    expect(await screen.findByText("恢复后的记录")).toBeVisible();
    expect(api.resumeAgentTask).toHaveBeenCalledWith("task");
    expect(api.streamAgentEvents).toHaveBeenCalledWith("task", 9, expect.any(AbortSignal), expect.any(Function));
    expect(screen.getAllByText("原有记录")).toHaveLength(1);
    expect(screen.queryByRole("button", { name: "断点续跑" })).toBeNull();
  });

  it("recovers from a process crash after a live-only delta", async () => {
    vi.mocked(api.getAgentTask).mockResolvedValue(task({ status: "running" }));
    const cursors: (number | undefined)[] = [];
    vi.mocked(api.streamAgentEvents).mockImplementation(async function* (_id, cursor, signal, onOpen) {
      cursors.push(cursor);
      onOpen?.();
      if (cursors.length === 1) {
        yield recorded(1, "已保存");
        yield recorded(2, "进行中", { event_type: "thinking_delta" });
      } else {
        yield recorded(2, "从检查点继续");
      }
      await new Promise(resolve => signal?.addEventListener("abort", resolve, { once: true }));
    });
    const { result } = renderHook(() => useAgentAuditState("task"));
    await waitFor(() => expect(result.current.trace.rows).toHaveLength(2));
    vi.mocked(api.getAgentTask).mockResolvedValue(task({ status: "failed" }));
    await act(async () => { result.current.task.refresh(); });
    await waitFor(() => expect(result.current.trace.connection).toBe("history"));
    vi.mocked(api.getAgentTask).mockResolvedValue(task({ status: "running" }));
    await act(async () => { result.current.task.refresh(); });
    await waitFor(() => expect(result.current.trace.rows).toHaveLength(3));
    expect(cursors).toEqual([0, 1]);
    expect(result.current.trace.rows[2]).toMatchObject({ text: "从检查点继续" });
  });

  it("loads rejected findings, shows measured coverage, and persists a human disposition", async () => {
    const confirmed = finding({ verification_tier: "tier_c_static", critic_verdict: "accepted" });
    const rejected = finding({ id: "fp", title: "已检查的信号", critic_verdict: "rejected_fp", critic_confidence: 0, critic_reasoning: "已有校验", counter_evidence: [{ check: "validator" }] });
    vi.mocked(api.getAgentFindings).mockResolvedValue([confirmed, rejected]);
    renderTask();
    expect(await screen.findByRole("tab", { name: "实时执行流" })).toHaveAttribute("aria-selected", "true");
    await userEvent.click(screen.getByRole("tab", { name: "漏洞与证据链" }));
    expect(await screen.findByText("校验缺失")).toBeVisible();
    expect(api.getAgentFindings).toHaveBeenCalledWith("task", { include_rejected: true, skip: 0, limit: 200 });
    expect(screen.getByRole("meter", { name: "切片覆盖率" })).toHaveAttribute("aria-valuenow", "75");
    expect(screen.getByText("Prompt 缓存命中率 25%")).toBeVisible();
    expect(screen.getByLabelText("审计阶段").children).toHaveLength(6);
    await userEvent.click(screen.getByRole("button", { name: /Critic 已拦截误报.*1/ }));
    expect(screen.getByText("已有校验")).toBeVisible();
    expect(screen.getByText("0%")).toBeVisible();
    expect(screen.getByText("validator")).toBeVisible();
    vi.mocked(api.updateAgentFinding).mockResolvedValue(finding({ id: "fp", status: "false_positive" }));
    vi.mocked(api.getAgentFindings).mockResolvedValue([confirmed, { ...rejected, status: "false_positive" }]);
    await userEvent.click(screen.getByRole("button", { name: "标为误报" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "标为误报" })).toBeDisabled());
    expect(api.updateAgentFinding).toHaveBeenCalledWith("task", "fp", { status: "false_positive" });
    await selectOption(userEvent.setup(), screen.getByRole("combobox", { name: "严重度" }), severityLabels.low);
    expect(screen.getByText("当前筛选下没有发现")).toBeVisible();
  });

  it("combines finding type, keyword and manual status across the automated groups", async () => {
    const user = userEvent.setup();
    const accepted = finding({ verification_tier: "tier_c_static", critic_verdict: "accepted", file_path: "src/checks.ts" });
    vi.mocked(api.getAgentFindings).mockResolvedValue([
      { ...accepted, id: "amount", title: "Amount limit", file_path: "src/ledger.ts", cwe_id: "CWE-20",
        vulnerability_type: "Validation", description: "Decimal precision", status: "needs_review" },
      { ...accepted, id: "legacy", title: "Legacy input", vulnerability_type: "Validation", status: "open" },
      { ...accepted, id: "role", title: "Role check", vulnerability_type: "Access", status: "new" },
      finding({ id: "owner", title: "Owner check", vulnerability_type: "Access", status: "confirmed", file_path: "src/owner.ts" }),
    ]);
    renderTask();
    await user.click(await screen.findByRole("tab", { name: "漏洞与证据链" }));
    const type = screen.getByRole("combobox", { name: "漏洞类型" });
    const status = screen.getByRole("combobox", { name: "处置状态" });
    const severity = screen.getByRole("combobox", { name: "严重度" });
    const search = screen.getByRole("searchbox");
    await user.click(type);
    expect((await screen.findAllByRole("option")).map(option => option.textContent)).toEqual(["全部类型", "Access", "Validation"]);

    await user.click(screen.getByRole("option", { name: "Validation" }));
    expect(screen.getByText("Legacy input")).toBeVisible();
    expect(screen.queryByText("Role check")).toBeNull();
    await selectOption(user, status, statusLabels.needs_review);
    expect(screen.getByText("Amount limit")).toBeVisible();
    expect(screen.queryByText("Legacy input")).toBeNull();
    expect(screen.getByRole("button", { name: /已确证高置信.*1/ })).toHaveAttribute("aria-pressed", "true");
    await selectOption(user, severity, severityLabels.high);
    await user.type(search, "cWe-99");
    expect(screen.getByText("当前筛选下没有发现")).toBeVisible();

    await user.click(screen.getByRole("button", { name: "清除筛选" }));
    expect(search).toHaveValue("");
    expect(type).toHaveTextContent("全部类型");
    expect(status).toHaveTextContent("全部处置状态");
    expect(severity).toHaveTextContent("全部严重度");
    expect(screen.queryByRole("button", { name: "清除筛选" })).toBeNull();
    expect(screen.getAllByRole("article")).toHaveLength(3);
    for (const term of ["AMOUNT", "LEDGER", "  cWe-20  ", "precision"]) {
      fireEvent.change(search, { target: { value: term } });
      expect(screen.getAllByRole("article")).toHaveLength(1);
      expect(screen.getByText("Amount limit")).toBeVisible();
    }
    fireEvent.change(search, { target: { value: "vALIDation" } });
    expect(screen.getAllByRole("article")).toHaveLength(2);
    await user.clear(search);
    await selectOption(user, status, i18n.t("agent:newOrOpen"));
    expect(screen.getAllByRole("article")).toHaveLength(2);
    expect(screen.getByText("Legacy input")).toBeVisible();
    expect(screen.getByText("Role check")).toBeVisible();
    await selectOption(user, status, statusLabels.confirmed);
    expect(screen.getByText("Owner check")).toBeVisible();
  });

  it("marks a finding as suspicious and displays the refreshed needs_review status", async () => {
    const user = userEvent.setup();
    const entry = finding();
    const updated = { ...entry, status: "needs_review" };
    vi.mocked(api.getAgentFindings).mockResolvedValue([entry]);
    renderTask();
    await user.click(await screen.findByRole("tab", { name: "漏洞与证据链" }));
    const status = screen.getByRole("combobox", { name: "处置状态" });
    await selectOption(user, status, i18n.t("agent:newOrOpen"));
    vi.mocked(api.updateAgentFinding).mockResolvedValue(updated);
    vi.mocked(api.getAgentFindings).mockResolvedValue([updated]);
    await user.click(screen.getByRole("button", { name: "可疑 / 待复核" }));
    expect(api.updateAgentFinding).toHaveBeenCalledWith(entry.task_id, entry.id, { status: "needs_review" });
    expect(await screen.findByText("当前筛选下没有发现")).toBeVisible();
    await selectOption(user, status, statusLabels.needs_review);
    expect(screen.getByRole("button", { name: "可疑 / 待复核" })).toBeDisabled();
    expect(screen.getByText("人工处置")).toHaveTextContent("可疑 / 待复核");
  });

  it("links agents to slices and custom rules to recorded signal hits and findings", async () => {
    vi.mocked(api.getAgentSlices).mockResolvedValue([{
      id: "slice", task_id: "task", slice_key: "module", slice_type: "entrypoint_module", title: "校验模块",
      priority: "P0", target_files: ["src/input.ts"], entry_points: [], signal_ids: ["signal"], status: "skipped_budget",
      assigned_agent_id: "one", findings_count: 1, duration_ms: null,
    }]);
    vi.mocked(api.getAgentBlackboard).mockResolvedValue([{
      id: "note", task_id: "task", note_type: "custom_rule", note_key: "bounds", author_agent_id: "one",
      created_at: "2026-01-01T00:00:00Z", payload: { rule_id: "bounds" },
    }]);
    vi.mocked(api.getAgentSignals).mockResolvedValue([{
      id: "signal", task_id: "task", tool_name: "custom_rule", rule_id: "bounds", cwe_id: null, severity: "high",
      file_path: "src/input.ts", line_start: 1, line_end: 2, message: "输入范围", snippet: null,
      cluster_key: "input", triage_status: "confirmed", linked_finding_id: "finding",
    }]);
    renderTask();
    await userEvent.click(await screen.findByRole("tab", { name: "审计切片" }));
    expect(screen.getByText("其余 1 个因配额暂缓的切片").closest("details")).toHaveAttribute("open");
    await userEvent.click(screen.getByRole("tab", { name: "Agent 执行树" }));
    await userEvent.click(await screen.findByRole("button", { name: "校验模块" }));
    expect(screen.getByText("src/input.ts")).toBeVisible();
    expect(screen.getByText("预算不足，已跳过")).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Agent one" }));
    expect(screen.getByRole("heading", { name: "Agent 详情" })).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: /分配切片.*校验模块/ }));
    expect(screen.getByLabelText("按 Agent 筛选")).toHaveTextContent("全部 Agent");
    expect(screen.getByText("src/input.ts")).toBeVisible();
    await userEvent.click(screen.getByRole("tab", { name: "攻击面与安全黑板" }));
    expect(screen.getByText("1 条关联信号")).toBeVisible();
    await userEvent.click(screen.getByText("1 条关联信号"));
    await userEvent.click(screen.getByRole("button", { name: /src\/input.ts:1-2.*输入范围/ }));
    expect(screen.getByRole("tab", { name: "SAST 信号消化池" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("button", { name: "查看关联发现" })).toBeVisible();
    await userEvent.click(screen.getByRole("tab", { name: "攻击面与安全黑板" }));
    await userEvent.click(screen.getByRole("tab", { name: "SAST 信号消化池" }));
    await selectOption(userEvent.setup(), screen.getByLabelText("信号工具"), "bandit");
    expect(screen.getByText("当前筛选下没有信号")).toBeVisible();
    await selectOption(userEvent.setup(), screen.getByLabelText("信号工具"), "custom_rule");
    await userEvent.click(screen.getByText("输入范围"));
    await userEvent.click(screen.getByRole("button", { name: "查看关联发现" }));
    expect(screen.getByText("校验缺失")).toBeVisible();
  });

  it("renders atomic calls in arrival order and opens the evidence matching a runtime candidate ID", async () => {
    const rejected = finding({ id: "database-id", candidate_id: "candidate", critic_verdict: "rejected_fp", title: "有边界检查", critic_reasoning: "先前已检查" });
    vi.mocked(api.getAgentFindings).mockResolvedValue([finding(), rejected]);
    vi.mocked(api.getAgentEvents).mockResolvedValue([
      recorded(1, "", { event_type: "tool_batch_start", agent_id: "one", payload: { count: 2 } }),
      recorded(2, "", { event_type: "tool_call", agent_id: "one", tool_name: "read", payload: { arguments: { path: "a.ts" }, call_id: "a" } }),
      recorded(3, "已记录", { event_type: "thinking", agent_id: "two", payload: { channel: "reasoning" } }),
      recorded(4, "", { event_type: "tool_call", agent_id: "one", tool_name: "list", payload: { call_id: "b" } }),
      recorded(5, "", { event_type: "tool_result", agent_id: "one", tool_name: "read", payload: { call_id: "a", duration_ms: 0, output: "file content" } }),
      recorded(6, "🔎 复核结果", { event_type: "finding_rejected_fp", payload: { artifact: { finding_id: "candidate", verdict: "rejected_fp", reasoning: "边界已验证" } } }),
      recorded(7, "submit_artifact", { event_type: "finding_new", finding_id: "finding" }),
    ]);
    renderTask();
    expect(await screen.findByText("复核结果")).toBeVisible();
    const entries = within(screen.getByLabelText("执行流记录")).getAllByRole("listitem");
    const tags = ["TOOL", "THINK", "TOOL", "CRITIC", "VULN"];
    expect(entries).toHaveLength(tags.length);
    tags.forEach((tag, i) => expect(within(entries[i]).getByText(tag)).toBeVisible());
    expect(within(entries[1]).getByText("已记录")).toBeVisible();
    expect(within(entries[0]).getByText("Done")).toBeVisible();
    expect(within(entries[0]).getByText("0 ms")).toBeVisible();
    await userEvent.click(within(entries[0]).getByRole("button", { name: "展开 read" }));
    expect(within(entries[0]).getByText("file content")).toBeVisible();
    expect(within(entries[0]).getByText("Input")).toBeVisible();
    expect(within(entries[2]).getByText("Running")).toBeVisible();
    expect(within(entries[4]).getByText("校验缺失")).toBeVisible();
    expect(within(entries[4]).getByText("high")).toBeVisible();
    await userEvent.click(within(entries[3]).getByRole("button", { name: "展开 复核结果" }));
    expect(within(entries[3]).getByText("边界已验证")).toBeVisible();
    await userEvent.click(within(entries[3]).getByRole("button", { name: "查看证据链" }));
    expect(screen.getByRole("tab", { name: "漏洞与证据链" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("button", { name: /Critic 已拦截误报/ })).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByText("先前已检查")).toBeVisible();
  });

  it("groups budget-skipped slices and reveals the linked slice even inside that group", async () => {
    const base: api.AuditSlice = { id: "slice", task_id: "task", slice_key: "other", slice_type: "module", title: "跳过模块", priority: "P0",
      target_files: ["other.ts"], entry_points: [], signal_ids: [], status: "skipped_budget", assigned_agent_id: "one", findings_count: 0, duration_ms: null };
    vi.mocked(api.getAgentSlices).mockResolvedValue([base, { ...base, id: "done", status: "completed", title: "已完成的模块" },
      { ...base, id: "live", status: "running", title: "执行中的模块", priority: "P1" }]);
    renderTask();
    await userEvent.click(await screen.findByRole("tab", { name: "审计切片" }));
    const skipped = screen.getByText("其余 1 个因配额暂缓的切片").closest("details");
    expect(skipped).not.toHaveAttribute("open");
    expect(screen.getByText("执行中的模块").compareDocumentPosition(screen.getByText("已完成的模块")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    await userEvent.click(screen.getByRole("tab", { name: "Agent 执行树" }));
    await userEvent.click(screen.getByRole("button", { name: "跳过模块" }));
    const selectedSlice = screen.getByText("跳过模块").closest("details")!;
    expect(selectedSlice.parentElement?.closest("details")).toHaveAttribute("open");
    expect(within(selectedSlice).getByText("other.ts")).toBeVisible();
  });

  it("pauses auto-scroll and opens earlier server logs, including a short final page with sequence gaps", async () => {
    vi.mocked(api.getAgentEvents).mockResolvedValue(Array.from({ length: 125 }, (_, i) => recorded(i + 50, `日志 ${i + 50}`)));
    let deliver!: (page: api.AgentEvent[]) => void;
    vi.mocked(api.listAgentEvents).mockRejectedValueOnce(new Error("offline"))
      .mockImplementationOnce(() => new Promise(resolve => { deliver = resolve; }));
    renderTask();
    const load = await screen.findByRole("button", { name: "加载更早的服务器日志" });
    await userEvent.click(load);
    expect(await screen.findByRole("alert")).toHaveTextContent("加载更早的服务器日志失败");
    await userEvent.click(load);
    expect(load).toBeDisabled();
    expect(api.listAgentEvents).toHaveBeenLastCalledWith("task", { before_sequence: 50, limit: 500 }, expect.any(AbortSignal));
    expect(screen.getByRole("button", { name: "自动滚动" })).toHaveAttribute("aria-pressed", "false");
    await act(async () => deliver([recorded(3, "最早的日志"), recorded(25, "另一条旧日志")]));
    expect(await screen.findByText("最早的日志")).toBeVisible();
    expect(screen.getByText("另一条旧日志")).toBeVisible();
    expect(screen.queryByRole("button", { name: "加载更早的服务器日志" })).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByText("日志 174")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "显示后续记录" }));
    expect(screen.getByText("日志 174")).toBeVisible();
  });

  it("keeps the requested page boundary when live events arrive during a backwards read", async () => {
    const history = Array.from({ length: MAX_TRACE_ROWS + 1 }, (_, i) => recorded(i + 1, String(i + 1)));
    vi.mocked(api.getAgentTask).mockResolvedValue(task({ status: "running" }));
    vi.mocked(api.getAgentEvents).mockImplementation(async (_, params) => {
      const after = params?.after_sequence ?? 0;
      return history.slice(after, after + 500);
    });
    let send!: () => void;
    const live = new Promise<void>(resolve => { send = resolve; });
    vi.mocked(api.streamAgentEvents).mockImplementation(async function* (_id, _after, signal, onOpen) {
      onOpen?.();
      await live;
      yield recorded(history.length + 1, "live");
      await new Promise(resolve => signal?.addEventListener("abort", resolve, { once: true }));
    });
    let deliver!: (page: api.AgentEvent[]) => void;
    vi.mocked(api.listAgentEvents).mockImplementation(() => new Promise(resolve => { deliver = resolve; }));
    const { result } = renderHook(() => useAgentAuditState("task"));
    await waitFor(() => expect(result.current.trace.connection).toBe("live"));
    let request!: Promise<boolean>;
    act(() => { request = result.current.trace.loadEarlier(); });
    expect(api.listAgentEvents).toHaveBeenCalledWith("task", { before_sequence: 2, limit: 500 }, expect.any(AbortSignal));
    send();
    await waitFor(() => expect(result.current.trace.journal.getSnapshot().sequence).toBe(history.length + 1));
    await act(async () => { deliver(history.slice(0, 1)); await request; });
    expect(result.current.trace.rows.map(row => row.key)).toEqual([...history.map(event => event.id), String(history.length + 1)]);
    expect(result.current.trace.hasEarlierHistory).toBe(false);
  });

  it("shows live text and replaces it with its durable result while auto-scroll is paused", async () => {
    vi.mocked(api.getAgentTask).mockResolvedValue(task({ status: "running", completed_at: null, current_phase: "hunting" }));
    let finish!: () => void;
    const finalTurn = new Promise<void>(resolve => { finish = resolve; });
    vi.mocked(api.streamAgentEvents).mockImplementation(async function* (_id, _after, _signal, onOpen) {
      onOpen?.();
      yield recorded(1, "正在检查", { event_type: "thinking_delta", agent_id: "one" });
      await finalTurn;
      yield recorded(2, "已检查边界", { event_type: "thinking", agent_id: "one", payload: { channel: "thinking" } });
      yield { sequence: 3, event_type: "task_end", status: "completed" };
    });
    renderTask();
    expect(await screen.findByText("实时连接")).toBeVisible();
    expect(await screen.findByText("正在检查")).toBeVisible();
    expect(screen.getByLabelText("正在输出")).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "自动滚动" }));
    await userEvent.click(screen.getByRole("button", { name: "筛选 Agent Review Agent" }));
    expect(screen.getByLabelText("按 Agent 筛选")).toHaveTextContent("Review Agent");
    vi.mocked(api.getAgentTask).mockResolvedValue(task());
    finish();
    expect(await screen.findByText("已检查边界")).toBeVisible();
    expect(screen.queryByLabelText("正在输出")).toBeNull();
    expect(screen.queryByText("正在检查")).toBeNull();
    expect(screen.getAllByText("OUTPUT")).toHaveLength(1);
    expect(screen.getByRole("button", { name: "自动滚动" })).toHaveAttribute("aria-pressed", "false");
    await userEvent.click(screen.getByRole("button", { name: "按严重度查看漏洞与证据链" }));
    expect(screen.getByText("校验缺失")).toBeVisible();
  });

  it("stops reconnecting after the live stream expires", async () => {
    vi.mocked(api.getAgentTask).mockResolvedValue(task({ status: "running" }));
    vi.mocked(api.streamAgentEvents).mockImplementation(async function* () { throw new SessionExpiredError("expired"); });
    const { result } = renderHook(() => useAgentAuditState("task"));
    await waitFor(() => expect(result.current.trace.connection).toBe("error"));
    expect(result.current.trace.error).toBe("expired");
    expect(api.streamAgentEvents).toHaveBeenCalledOnce();
  });

  it("keeps Findings mounted without rendering it again when trace tokens arrive", async () => {
    vi.mocked(api.getAgentTask).mockResolvedValue(task({ status: "running" }));
    let send!: () => void;
    const release = new Promise<void>(resolve => { send = resolve; });
    vi.mocked(api.streamAgentEvents).mockImplementation(async function* (_id, _after, signal, onOpen) {
      onOpen?.();
      await release;
      yield { type: "thinking_delta", message: "one" };
      yield { type: "thinking_delta", message: " two" };
      await new Promise(resolve => signal?.addEventListener("abort", resolve, { once: true }));
    });
    const panel = vi.spyOn(await import("../components/FindingsPanel"), "FindingsPanel");
    try {
      renderTask();
      await screen.findByText("实时连接");
      await userEvent.click(screen.getByRole("tab", { name: "漏洞与证据链" }));
      expect(await screen.findByText("校验缺失")).toBeVisible();
      expect(panel).toHaveBeenCalled();
      const renders = panel.mock.calls.length;
      send();
      await screen.findByText(`1 ${i18n.t("agent:records")}`);
      expect(panel).toHaveBeenCalledTimes(renders);
      await userEvent.click(screen.getByRole("tab", { name: "实时执行流" }));
      expect(screen.getByText("one two")).toBeVisible();
    } finally {
      panel.mockRestore();
    }
  });

  it("reconnects a silent stream from the last durable event", async () => {
    vi.useFakeTimers();
    const transport = await vi.importActual<typeof api>("@/shared/api/agentTasks");
    vi.mocked(api.getAgentTask).mockResolvedValue(task({ status: "running" }));
    vi.mocked(api.streamAgentEvents).mockImplementation(transport.streamAgentEvents);
    const stalled = new ReadableStream<Uint8Array>({
      start(controller) { controller.enqueue(new TextEncoder().encode('data: {"sequence":1,"type":"info","message":"saved"}\n\n')); },
    });
    const fetch = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response(stalled))
      .mockResolvedValueOnce(new Response('data: {"sequence":2,"type":"task_end"}\n\n'));
    try {
      const { result } = renderHook(() => useAgentAuditState("task"));
      await act(async () => { await vi.advanceTimersByTimeAsync(0); });
      expect(result.current.trace.connection).toBe("live");
      await act(async () => { await vi.advanceTimersByTimeAsync(transport.SSE_IDLE_TIMEOUT_MS); });
      expect(result.current.trace.connection).toBe("retrying");
      expect(fetch.mock.calls[0][1]?.signal?.aborted).toBe(true);
      await act(async () => { await vi.advanceTimersByTimeAsync(1000); });
      expect(result.current.trace.connection).toBe("history");
      expect(fetch.mock.calls[1][0]).toBe("/api/v1/agent-tasks/task/events?after_sequence=1");
      expect(result.current.trace.rows).toMatchObject([{ text: "saved" }, { eventType: "task_end" }]);
    } finally {
      fetch.mockRestore();
      vi.useRealTimers();
    }
  });

  it("recovers missing sequences from history, resumes at the cursor, and applies the final snapshot", async () => {
    vi.mocked(api.getAgentTask).mockResolvedValueOnce(task({ status: "running", current_phase: "hunting", completed_at: null }))
      .mockResolvedValue(task());
    vi.mocked(api.getAgentEvents).mockResolvedValueOnce([recorded(1, "历史开始")])
      .mockResolvedValueOnce([recorded(2, "补回中间记录"), recorded(3, "实时记录")]).mockResolvedValue([]);
    vi.mocked(api.streamAgentEvents).mockImplementation(async function* (_id, _after, _signal, onOpen) {
      onOpen?.();
      yield recorded(3, "实时记录");
      yield { sequence: 4, type: "task_end", status: "completed" };
    });
    renderTask();
    expect(await screen.findByRole("tab", { name: "实时执行流" })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByText("补回中间记录")).toBeVisible();
    expect(screen.getAllByText("实时记录")).toHaveLength(1);
    expect(api.getAgentEvents).toHaveBeenCalledWith("task", { after_sequence: 1, limit: 500 });
    expect(api.streamAgentEvents).toHaveBeenCalledWith("task", 1, expect.any(AbortSignal), expect.any(Function));
    expect(await screen.findByText("历史回放")).toBeVisible();
    expect(await screen.findByText("COMPLETED")).toBeVisible();
  });

  it("discards a live delta whose durable result was already applied during gap backfill", async () => {
    vi.mocked(api.getAgentTask).mockResolvedValue(task({ status: "running" }));
    vi.mocked(api.getAgentEvents).mockResolvedValueOnce([recorded(1, "start")])
      .mockResolvedValueOnce([recorded(5, "final text", { event_type: "thinking", agent_id: "one" })]);
    vi.mocked(api.streamAgentEvents).mockImplementation(async function* () {
      yield recorded(4, "stale token", { event_type: "thinking_delta", agent_id: "one" });
      yield { sequence: 5, type: "task_end" };
    });
    const { result } = renderHook(() => useAgentAuditState("task"));
    await waitFor(() => expect(result.current.trace.connection).toBe("history"));
    expect(api.getAgentEvents).toHaveBeenCalledWith("task", { after_sequence: 1, limit: 500 });
    expect(result.current.trace.rows).toMatchObject([{ text: "start" }, { text: "final text", streaming: false }]);
  });

  it("advances the durable cursor when the last backfilled record is itself a delta", async () => {
    const token = recorded(3, "once", { event_type: "reasoning_delta", agent_id: "one" });
    vi.mocked(api.getAgentTask).mockResolvedValue(task({ status: "running" }));
    vi.mocked(api.getAgentEvents).mockResolvedValueOnce([recorded(1, "start")]).mockResolvedValueOnce([token]);
    vi.mocked(api.streamAgentEvents).mockImplementation(async function* () {
      yield token;
      yield { sequence: 3, type: "task_end" };
    });
    const { result } = renderHook(() => useAgentAuditState("task"));
    await waitFor(() => expect(result.current.trace.connection).toBe("history"));
    expect(result.current.trace.rows).toMatchObject([{ text: "start" }, { text: "once" }]);
  });

  it("renders coverage ledger and expandable multi-hop call chains in SurfacePanel when present", async () => {
    const user = userEvent.setup();
    vi.mocked(api.getAgentTask).mockResolvedValue(
      task({
        repo_stats: {
          files_total: 20,
          coverage_ledger: {
            total_registered: 20,
            first_party_analyzed: 11,
            first_party_pending: 1,
            deferred_by_budget: 2,
            skipped_generated: 3,
            skipped_vendor: 1,
            skipped_test: 1,
            skipped_asset: 1,
            deferred_samples: ["src/big/worker.ts"],
            reasons: { "src/big/worker.ts": "DEFERRED_BY_BUDGET" },
          },
          call_chains: [
            {
              chain_id: "chain-1",
              entrypoint_label: "POST /api/exec",
              entrypoint_file: "src/routes.ts",
              sink_label: "child_process.exec",
              sink_file: "src/runner.ts",
              sink_line: 42,
              hop_count: 3,
              severity: "high",
              cwe_id: "CWE-78",
              pattern_id: "cmd_exec",
              edge_kinds: ["di_binding", "polymorphic_impl"],
              hops: [
                { symbol_id: "s1", symbol: "execRoute", file_path: "src/routes.ts", line: 10, edge_kind: "entrypoint" },
                { symbol_id: "s2", symbol: "RunnerService.run", file_path: "src/service.ts", line: 24, edge_kind: "di_binding" },
                { symbol_id: "s3", symbol: "ShellRunner.exec", file_path: "src/runner.ts", line: 42, edge_kind: "polymorphic_impl" },
              ],
              guards_along_chain: [
                { file_path: "src/routes.ts", line: 8, symbol: "execRoute", kind: "auth_check", detail: "require_auth(user)" },
              ],
            },
          ],
        },
      }),
    );

    renderTask();
    await user.click(await screen.findByRole("tab", { name: "攻击面与安全黑板" }));

    const ledgerSection = screen.getByRole("region", { name: "覆盖台账" });
    expect(within(ledgerSection).getByText("已登记 20 个")).toBeVisible();
    expect(within(ledgerSection).getByText("11")).toBeVisible();
    expect(within(ledgerSection).getByText("2")).toBeVisible();
    expect(within(ledgerSection).getByText("3")).toBeVisible();
    await user.click(within(ledgerSection).getByText("暂缓文件示例（1）"));
    expect(within(ledgerSection).getByText("src/big/worker.ts")).toBeVisible();
    expect(within(ledgerSection).getByText("DEFERRED_BY_BUDGET")).toBeVisible();

    const chainSection = screen.getByRole("region", { name: "多跳调用链" });
    const chainDetails = chainSection.querySelector("details");
    const chainSummary = chainDetails?.querySelector("summary");
    expect(chainDetails).not.toBeNull();
    expect(chainSummary).not.toBeNull();
    expect(chainDetails).not.toHaveAttribute("open");
    expect(within(chainSummary!).getByText("3 跳")).toBeVisible();
    expect(within(chainSummary!).getByText("POST /api/exec")).toBeVisible();
    expect(within(chainSummary!).getByText("child_process.exec")).toBeVisible();
    expect(within(chainSummary!).getByText("src/runner.ts:42")).toBeVisible();
    expect(within(chainSummary!).getByText("di_binding · polymorphic_impl")).toBeVisible();
    expect(within(chainSummary!).getByText("1 处守卫")).toBeVisible();
    await user.click(within(chainSummary!).getByText("POST /api/exec"));
    expect(chainDetails).toHaveAttribute("open");
    expect(within(chainDetails!).getByText("RunnerService.run")).toBeVisible();
    expect(within(chainDetails!).getByText("src/service.ts:24")).toBeVisible();
    expect(within(chainDetails!).getByText("require_auth(user)")).toBeVisible();

    const repoStatsDetails = screen.getByText("仓库统计").closest("details");
    expect(repoStatsDetails).not.toBeNull();
    expect(within(repoStatsDetails!).queryByText("coverage_ledger")).toBeNull();
    expect(within(repoStatsDetails!).queryByText("call_chains")).toBeNull();
  });

  it("omits coverage ledger and multi-hop call chains sections when absent or empty", async () => {
    vi.mocked(api.getAgentTask).mockResolvedValue(
      task({
        repo_stats: {
          files_total: 5,
          call_chains: [],
        },
      }),
    );

    renderTask();
    await userEvent.click(await screen.findByRole("tab", { name: "攻击面与安全黑板" }));
    expect(await screen.findByText("仓库统计")).toBeVisible();
    expect(screen.queryByRole("region", { name: "覆盖台账" })).toBeNull();
    expect(screen.queryByRole("region", { name: "多跳调用链" })).toBeNull();
  });

  it("syncs state and shows info toast instead of failure when resume returns HTTP 409", async () => {
    const { AxiosError, AxiosHeaders } = await import("axios");
    const { toast } = await import("sonner");
    const infoSpy = vi.spyOn(toast, "info").mockImplementation(() => "" as never);
    const errorSpy = vi.spyOn(toast, "error").mockImplementation(() => "" as never);
    try {
      vi.mocked(api.getAgentTask).mockResolvedValue(task({ status: "cancelled" }));
      vi.mocked(api.resumeAgentTask).mockImplementation(async () => {
        vi.mocked(api.getAgentTask).mockResolvedValue(task({ status: "running", completed_at: null }));
        throw new AxiosError(
          "Conflict",
          "ERR_BAD_REQUEST",
          { headers: new AxiosHeaders() },
          undefined,
          {
            status: 409,
            statusText: "Conflict",
            headers: {},
            config: { headers: new AxiosHeaders() },
            data: { detail: "任务已在运行中或已提交恢复请求" },
          },
        );
      });
      vi.mocked(api.streamAgentEvents).mockImplementation(async function* (_id, _cursor, signal, onOpen) {
        onOpen?.();
        await new Promise(resolve => signal?.addEventListener("abort", resolve, { once: true }));
      });
      renderTask();
      const resumeBtn = await screen.findByRole("button", { name: "断点续跑" });
      await userEvent.click(resumeBtn);
      await waitFor(() => expect(screen.queryByRole("button", { name: "断点续跑" })).toBeNull());
      expect(infoSpy).toHaveBeenCalledWith("任务已在运行中，已同步最新进度");
      expect(errorSpy).not.toHaveBeenCalled();
    } finally {
      infoSpy.mockRestore();
      errorSpy.mockRestore();
    }
  });

  it("refreshes a stopped v2 task on window focus and reconnects to live streaming", async () => {
    vi.mocked(api.getAgentTask).mockResolvedValue(task({ status: "cancelled" }));
    vi.mocked(api.streamAgentEvents).mockImplementation(async function* (_id, _cursor, signal, onOpen) {
      onOpen?.();
      yield recorded(1, "自动恢复后实时日志");
      await new Promise(resolve => signal?.addEventListener("abort", resolve, { once: true }));
    });
    const { result } = renderHook(() => useAgentAuditState("task"));
    await waitFor(() => expect(result.current.trace.connection).toBe("history"));
    expect(result.current.running).toBe(false);

    vi.mocked(api.getAgentTask).mockResolvedValue(task({ status: "running", completed_at: null }));
    await act(async () => {
      window.dispatchEvent(new Event("focus"));
    });
    await waitFor(() => expect(result.current.running).toBe(true));
    await waitFor(() => expect(result.current.trace.connection).toBe("live"));
    await waitFor(() => expect(result.current.trace.rows.some(r => "text" in r && r.text === "自动恢复后实时日志")).toBe(true));
  });
});
