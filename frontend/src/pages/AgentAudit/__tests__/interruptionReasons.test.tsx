import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import i18n from "@/i18n";
import enAgent from "@/i18n/locales/en/agent";
import zhAgent from "@/i18n/locales/zh/agent";
import * as agentTasksApi from "@/shared/api/agentTasks";
import { api as projects } from "@/shared/api/database";
import type { AgentTreeNode } from "@/shared/api/agentTasks";
import type { Project } from "@/shared/types";
import { task, treeNodes } from "./fixtures";
import AgentAuditPage from "../index";
import { AgentTreeNodeItem } from "../components/AgentTreeNode";
import { StatusBadge } from "../components/StatusBadge";
import { isTaskComplete } from "../utils";
import { elapsedTime, extractInterruptionReasons, statusLabels } from "../workbench";

vi.mock("@/shared/context/AuthContext", () => ({ useAuth: () => ({ user: { id: "me", role: "member" } }) }));
vi.mock("@/shared/api/database", () => ({ api: { getProjectById: vi.fn() } }));
vi.mock("@/shared/api/agentTasks", async importOriginal => ({
  ...await importOriginal<typeof agentTasksApi>(),
  getAgentTask: vi.fn(),
  getAgentFindings: vi.fn(),
  getAgentTree: vi.fn(),
  getAgentSlices: vi.fn(),
  getAgentBlackboard: vi.fn(),
  getAgentSignals: vi.fn(),
  listAgentEvents: vi.fn(),
  streamAgentEvents: vi.fn(),
}));

const project: Project = {
  id: "project",
  name: "Code",
  source_type: "repository",
  is_active: true,
  owner_id: "owner",
  default_branch: "main",
  programming_languages: "[]",
  created_at: "",
  updated_at: "",
  current_user_role: "member",
};

function makeNode(overrides: Partial<AgentTreeNode>): AgentTreeNode {
  return {
    id: "n-1",
    agent_id: "hunter-1",
    agent_name: "Hunter",
    agent_type: "hunter",
    role: "hunter",
    parent_agent_id: "orchestrator",
    depth: 1,
    task_description: null,
    knowledge_modules: null,
    status: "max_iterations",
    result_summary: null,
    findings_count: 0,
    iterations: 0,
    tokens_used: 0,
    tool_calls: 0,
    duration_ms: null,
    children: [],
    ...overrides,
  };
}

function setupWorkbenchMocks(customTask: ReturnType<typeof task>, customNodes: AgentTreeNode[]) {
  vi.mocked(projects.getProjectById).mockResolvedValue(project);
  vi.mocked(agentTasksApi.getAgentTask).mockResolvedValue(customTask);
  vi.mocked(agentTasksApi.getAgentFindings).mockResolvedValue([]);
  vi.mocked(agentTasksApi.getAgentTree).mockResolvedValue({
    task_id: customTask.id,
    root_agent_id: "orchestrator",
    total_agents: 2,
    running_agents: 0,
    completed_agents: 1,
    failed_agents: 1,
    total_findings: 0,
    nodes: customNodes,
  });
  vi.mocked(agentTasksApi.getAgentSlices).mockResolvedValue([]);
  vi.mocked(agentTasksApi.getAgentBlackboard).mockResolvedValue([]);
  vi.mocked(agentTasksApi.getAgentSignals).mockResolvedValue([]);
  vi.mocked(agentTasksApi.listAgentEvents).mockResolvedValue([]);
  vi.mocked(agentTasksApi.streamAgentEvents).mockImplementation(async function* () {});
}

afterEach(async () => {
  cleanup();
  vi.restoreAllMocks();
  await act(() => i18n.changeLanguage("zh"));
});

describe("partial interruption reasons", () => {
  it("keeps EN and ZH interruption keys in parity", () => {
    const keys = [
      "statusMaxIterations",
      "statusTimedOut",
      "interruptionDetails",
      "hideInterruptionDetails",
      "inspectFailedAgent",
      "interruptionReasonInline",
      "maxIterationsFallbackReason",
    ] as const;
    for (const key of keys) {
      expect(enAgent[key]).toBeTruthy();
      expect(zhAgent[key]).toBeTruthy();
    }
  });

  it("renders structured interruption reasons, expands details, and jumps to the failed agent", async () => {
    const failedNode = makeNode({
      id: "n-h1",
      agent_id: "hunter-1",
      agent_name: "Auth Hunter",
      iterations: 15,
      tool_calls: 22,
      tokens_used: 4200,
      result_summary: "达到最大迭代轮数上限（15/15 轮），未在限定轮数内提交终态结果",
    });
    const root: AgentTreeNode = treeNodes([
      { agent_id: "orchestrator", agent_name: "Orchestrator", role: "orchestrator", children: [failedNode] },
    ])[0];
    const partialTask = task({
      status: "completed",
      error_message:
        "审计尚未完整完成（已完成 1/3 个切片；中断原因：[Hunter · Auth Hunter] 达到最大迭代轮数上限（15/15 轮），未在限定轮数内提交终态结果），可点击断点续跑继续审计。",
      attack_surface_summary: {
        interruption_reasons: [
          {
            agent_id: "hunter-1",
            agent_name: "Auth Hunter",
            role: "hunter",
            status: "max_iterations",
            iterations: 15,
            reason: "达到最大迭代轮数上限（15/15 轮），未在限定轮数内提交终态结果",
          },
        ],
      },
    });
    setupWorkbenchMocks(partialTask, [root]);
    await act(() => i18n.changeLanguage("zh"));
    render(
      <MemoryRouter initialEntries={["/agent-audit/task"]} future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <Routes>
          <Route path="/agent-audit/:taskId" element={<AgentAuditPage />} />
        </Routes>
      </MemoryRouter>
    );
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("达到最大迭代轮数上限");
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "中断原因 (1)" }));
    expect(screen.getByText("[Hunter · Auth Hunter]")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "定位 Agent" }));
    expect(await screen.findByText("Agent 详情")).toBeVisible();
  });

  it("derives interruption reason inline for legacy generic partial tasks", async () => {
    const failedNode = makeNode({
      id: "n-h2",
      agent_id: "hunter-2",
      agent_name: "Billing Slice",
      iterations: 8,
      tool_calls: 12,
      tokens_used: 3100,
      result_summary: null,
    });
    const root: AgentTreeNode = treeNodes([
      { agent_id: "orchestrator", agent_name: "Orchestrator", role: "orchestrator", children: [failedNode] },
    ])[0];
    const legacyTask = task({
      error_message: "审计尚未完整完成，可点击断点续跑继续审计。",
      attack_surface_summary: {},
    });
    expect(extractInterruptionReasons(legacyTask, [root])).toEqual([
      expect.objectContaining({
        agent_id: "hunter-2",
        status: "max_iterations",
        reason: "达到最大迭代轮数上限（8 轮），未在限定轮数内完成提交",
      }),
    ]);
    setupWorkbenchMocks(legacyTask, [root]);
    await act(() => i18n.changeLanguage("zh"));
    render(
      <MemoryRouter initialEntries={["/agent-audit/task"]} future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <Routes>
          <Route path="/agent-audit/:taskId" element={<AgentAuditPage />} />
        </Routes>
      </MemoryRouter>
    );
    const alert = await screen.findByRole("alert");
    await waitFor(() => {
      expect(alert).toHaveTextContent("中断原因：[Billing Slice]");
      expect(alert).toHaveTextContent("达到最大迭代轮数上限（8 轮）");
    });
  });

  it("shows localized status label and truncated reason preview in AgentTreeNode", async () => {
    await act(() => i18n.changeLanguage("zh"));
    expect(statusLabels.max_iterations).toBe("达到迭代上限");
    const node = makeNode({
      id: "n-h3",
      agent_id: "hunter-3",
      agent_name: "API Hunter",
      iterations: 10,
      tool_calls: 14,
      tokens_used: 2000,
      result_summary: "达到最大迭代轮数上限（10/10 轮）",
    });
    render(<AgentTreeNodeItem node={node} selectedId={null} onSelect={vi.fn()} />);
    expect(screen.getByText("达到迭代上限")).toBeVisible();
    expect(screen.getByText("达到最大迭代轮数上限（10/10 轮）")).toBeVisible();
  });

  it("renders partial status distinctly in Chinese and English and treats it as terminal", async () => {
    await act(() => i18n.changeLanguage("zh"));
    expect(statusLabels.partial).toBe("部分完成");
    expect(isTaskComplete("partial")).toBe(true);
    expect(
      elapsedTime(
        {
          status: "partial",
          started_at: "2026-12-24T00:00:00Z",
          completed_at: "2026-12-24T00:02:00Z",
          active_duration_ms: 120000,
          run_started_at: null,
        },
        Date.parse("2026-12-24T00:10:00Z")
      )
    ).toBe("2m 0s");
    const { rerender } = render(<StatusBadge status="partial" size="sm" />);
    expect(screen.getByLabelText("部分完成")).toHaveTextContent("PARTIAL");
    await act(() => i18n.changeLanguage("en"));
    rerender(<StatusBadge status="partial" size="sm" />);
    expect(statusLabels.partial).toBe("Partial");
    expect(screen.getByLabelText("Partial")).toHaveTextContent("PARTIAL");
  });
});
