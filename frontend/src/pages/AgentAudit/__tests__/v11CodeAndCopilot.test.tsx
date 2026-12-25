import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { toast } from "sonner";
import i18n from "@/i18n";
import * as agentTasksApi from "@/shared/api/agentTasks";
import { api as projects } from "@/shared/api/database";
import { apiClient } from "@/shared/api/serverClient";
import * as interactiveApi from "@/shared/api/interactiveWorkbench";
import type { Project } from "@/shared/types";
import AgentAuditPage from "../index";
import { SourceCodeDrawer } from "../components/SourceCodeDrawer";
import { AuditCopilotDrawer } from "../components/AuditCopilotDrawer";
import { finding, task, treeNodes } from "./fixtures";

vi.mock("@/shared/context/AuthContext", () => ({
  useAuth: () => ({ user: { id: "me", role: "member" } }),
}));
vi.mock("@/shared/api/database", () => ({
  api: { getProjectById: vi.fn() },
}));
vi.mock("@/shared/api/agentTasks", async (importOriginal) => ({
  ...(await importOriginal<typeof agentTasksApi>()),
  getAgentTask: vi.fn(),
  getAgentFindings: vi.fn(),
  getAgentTree: vi.fn(),
  getAgentSlices: vi.fn(),
  getAgentBlackboard: vi.fn(),
  getAgentSignals: vi.fn(),
  getAgentEvents: vi.fn(),
  listAgentEvents: vi.fn(),
  streamAgentEvents: vi.fn(),
  getAgentFindingReviews: vi.fn(),
}));

const project: Project = {
  id: "project",
  name: "RuoYi",
  source_type: "repository",
  is_active: true,
  owner_id: "owner",
  default_branch: "main",
  programming_languages: "[]",
  created_at: "",
  updated_at: "",
  current_user_role: "member",
};

const sampleSourceFile: interactiveApi.SourceFileResponse = {
  file_path: "ruoyi-framework/ShiroConfig.java",
  language: "java",
  total_lines: 180,
  start_line: 100,
  end_line: 104,
  lines: [
    { line_no: 100, text: "public ShiroFilterFactoryBean shiroFilter() {", highlighted: false },
    { line_no: 101, text: "    Map<String, String> map = new LinkedHashMap<>();", highlighted: false },
    { line_no: 102, text: '    map.put("/common/download**", "anon");', highlighted: true },
    { line_no: 103, text: '    map.put("/admin/**", "user");', highlighted: false },
    { line_no: 104, text: "}", highlighted: false },
  ],
  finding_refs: [
    {
      finding_id: "f-shiro",
      title: "Shiro 匿名下载路径绕过",
      severity: "high",
      line_start: 102,
      line_end: 102,
    },
  ],
};

beforeEach(async () => {
  vi.restoreAllMocks();
  await act(() => i18n.changeLanguage("zh"));
  HTMLElement.prototype.scrollIntoView ??= () => {};
  vi.mocked(projects.getProjectById).mockResolvedValue(project);
  vi.mocked(agentTasksApi.getAgentFindingReviews).mockResolvedValue([]);
  vi.mocked(agentTasksApi.getAgentEvents).mockResolvedValue([]);
  vi.mocked(agentTasksApi.getAgentSlices).mockResolvedValue([]);
  vi.mocked(agentTasksApi.getAgentSignals).mockResolvedValue([]);
  vi.mocked(agentTasksApi.getAgentBlackboard).mockResolvedValue([]);
  vi.mocked(agentTasksApi.getAgentTree).mockResolvedValue({
    task_id: "task",
    root_agent_id: "orch-1",
    total_agents: 1,
    running_agents: 0,
    completed_agents: 1,
    failed_agents: 0,
    total_findings: 1,
    nodes: treeNodes([{ agent_id: "orch-1", agent_name: "Orchestrator", role: "orchestrator" }]),
  });
  vi.mocked(agentTasksApi.streamAgentEvents).mockImplementation(async function* (_id, _after, signal, onOpen) {
    onOpen?.();
    await new Promise((resolve) => signal?.addEventListener("abort", resolve, { once: true }));
  });
});

afterEach(async () => {
  cleanup();
  vi.restoreAllMocks();
  await act(() => i18n.changeLanguage("zh"));
});

describe("interactiveWorkbench API client contract", () => {
  it("hits all 6 backend endpoints with exact URLs and payloads", async () => {
    const getSpy = vi.spyOn(apiClient, "get").mockResolvedValue({ data: {} });
    const postSpy = vi.spyOn(apiClient, "post").mockResolvedValue({ data: {} });

    await interactiveApi.fetchTaskSourceFile("task-1", "src/app.py", 10, 80);
    expect(getSpy).toHaveBeenCalledWith(
      "/agent-tasks/task-1/source-file",
      expect.objectContaining({ params: { path: "src/app.py", start: 10, end: 80 } }),
    );

    await interactiveApi.getAuditCopilotHistory("task-1");
    expect(getSpy).toHaveBeenCalledWith(
      "/agent-tasks/task-1/copilot/history",
      expect.any(Object),
    );

    await interactiveApi.askAuditCopilot("task-1", {
      question: "检查越权",
      allow_sandbox: true,
      promote_findings: false,
    });
    expect(postSpy).toHaveBeenCalledWith("/agent-tasks/task-1/copilot/ask", {
      question: "检查越权",
      allow_sandbox: true,
      promote_findings: false,
    });

    await interactiveApi.runVariantSweep("task-1", "f-1", {
      include_sibling_projects: true,
      max_matches: 25,
    });
    expect(postSpy).toHaveBeenCalledWith("/agent-tasks/task-1/findings/f-1/variant-sweep", {
      include_sibling_projects: true,
      max_matches: 25,
    });

    await interactiveApi.replayFindingPoc("task-1", "f-1", {
      mode: "sandbox",
      script_language: "python",
      script_content: "print('ok')",
    });
    expect(postSpy).toHaveBeenCalledWith("/agent-tasks/task-1/findings/f-1/replay", {
      mode: "sandbox",
      script_language: "python",
      script_content: "print('ok')",
    });

    await interactiveApi.generateRegressionPack("task-1", "f-1", { verify_in_sandbox: false });
    expect(postSpy).toHaveBeenCalledWith("/agent-tasks/task-1/findings/f-1/regression-pack", {
      verify_in_sandbox: false,
    });
  });
});

describe("SourceCodeDrawer", () => {
  it("loads source lines, highlights target/evidence lines, copies snippet, triggers Ask Copilot, and closes on Escape", async () => {
    const user = userEvent.setup();
    const fetchSpy = vi
      .spyOn(interactiveApi, "fetchTaskSourceFile")
      .mockResolvedValue(sampleSourceFile);
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });

    const onClose = vi.fn();
    const onAskCopilot = vi.fn();
    const onSelectFinding = vi.fn();

    render(
      <SourceCodeDrawer
        taskId="task-1"
        target={{ filePath: "ruoyi-framework/ShiroConfig.java", lineStart: 102, lineEnd: 103 }}
        onClose={onClose}
        onAskCopilot={onAskCopilot}
        onSelectFinding={onSelectFinding}
      />,
    );

    const dialog = await screen.findByRole("dialog", { name: "源码预览" });
    expect(within(dialog).getByText("ruoyi-framework/ShiroConfig.java:102-103")).toBeVisible();
    await waitFor(() => expect(fetchSpy).toHaveBeenCalledTimes(1));
    expect(fetchSpy).toHaveBeenCalledWith(
      "task-1",
      "ruoyi-framework/ShiroConfig.java",
      77,
      197,
      expect.any(AbortSignal),
    );

    // Line highlights: 102 (backend highlighted + range) & 103 (range) are highlighted; 101 is not
    const line101 = dialog.querySelector('[data-line="101"]');
    const line102 = dialog.querySelector('[data-line="102"]');
    const line103 = dialog.querySelector('[data-line="103"]');
    expect(line101).toHaveAttribute("data-highlighted", "false");
    expect(line102).toHaveAttribute("data-highlighted", "true");
    expect(line103).toHaveAttribute("data-highlighted", "true");

    // Related finding click jumps to finding
    await user.click(within(dialog).getByRole("button", { name: "Shiro 匿名下载路径绕过" }));
    expect(onSelectFinding).toHaveBeenCalledWith("f-shiro");

    // Copy snippet copies highlighted lines
    await user.click(within(dialog).getByRole("button", { name: "复制代码片段" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
    expect(writeText).toHaveBeenCalledWith(
      '    map.put("/common/download**", "anon");\n    map.put("/admin/**", "user");',
    );
    expect(within(dialog).getByText("已复制")).toBeVisible();

    // Ask Copilot about this code
    await user.click(within(dialog).getByRole("button", { name: "向 Copilot 追问这段代码" }));
    expect(onAskCopilot).toHaveBeenCalledWith({
      filePath: "ruoyi-framework/ShiroConfig.java",
      lineStart: 102,
      lineEnd: 103,
      snippet: '    map.put("/common/download**", "anon");\n    map.put("/admin/**", "user");',
    });

    // Escape closes drawer
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});

describe("AuditCopilotDrawer", () => {
  it("loads history, toggles sandbox/promote flags, runs preset & custom asks, renders tool calls, jumps to source & promoted findings", async () => {
    const user = userEvent.setup();
    vi.spyOn(interactiveApi, "getAuditCopilotHistory").mockResolvedValue({
      thread_id: "thread-42",
      messages: [
        {
          id: "m-1",
          role: "user",
          content: "历史问题：Shiro 配置是否安全？",
          created_at: "2026-01-01T00:00:00Z",
        },
        {
          id: "m-2",
          role: "assistant",
          content: "已核验 ShiroFilterFactoryBean 存在匿名放行。",
          tool_calls: [{ name: "code_search", summary: "命中 ShiroConfig.java 2 处" }],
          cited_locations: [
            { file_path: "ruoyi-framework/ShiroConfig.java", line_start: 102, line_end: 102 },
          ],
          created_at: "2026-01-01T00:00:05Z",
        },
      ],
    });

    const askSpy = vi.spyOn(interactiveApi, "askAuditCopilot").mockResolvedValue({
      thread_id: "thread-42",
      answer: "发现同一 Controller 中 export 接口缺少 @RequiresPermissions 校验。",
      tool_calls: [
        { name: "trace_call_chain", summary: "追踪 SysUserController -> export()" },
        { name: "sandbox_verify", summary: "隔离沙箱验证通过 (exit=0)" },
      ],
      cited_locations: [
        { file_path: "ruoyi-admin/SysUserController.java", line_start: 145, line_end: 152 },
      ],
      promoted_findings: [
        {
          id: "f-promoted-99",
          title: "SysUserController.export 垂直越权",
          severity: "high",
          file_path: "ruoyi-admin/SysUserController.java",
          line_start: 145,
        },
      ],
      created_at: "2026-01-01T00:01:00Z",
    });

    const onOpenSource = vi.fn();
    const onSelectFinding = vi.fn();
    const onFindingsPromoted = vi.fn();

    render(
      <AuditCopilotDrawer
        taskId="task-1"
        open
        onClose={vi.fn()}
        context={{ filePath: "ruoyi-admin/SysUserController.java", lineStart: 88, lineEnd: 95 }}
        onOpenSource={onOpenSource}
        onSelectFinding={onSelectFinding}
        onFindingsPromoted={onFindingsPromoted}
      />,
    );

    const dialog = await screen.findByRole("dialog", { name: "审计 Copilot" });
    expect(await within(dialog).findByText("历史问题：Shiro 配置是否安全？")).toBeVisible();
    expect(within(dialog).getByText("已核验 ShiroFilterFactoryBean 存在匿名放行。")).toBeVisible();
    expect(within(dialog).getByText("上下文：ruoyi-admin/SysUserController.java:88-95")).toBeVisible();

    // All 3 quick-prompt presets present
    expect(within(dialog).getByRole("button", { name: "分析能否组合提权" })).toBeVisible();
    const siblingPreset = within(dialog).getByRole("button", { name: "检查同 Controller 其他越权点" });
    expect(siblingPreset).toBeVisible();
    expect(within(dialog).getByRole("button", { name: "在沙箱里写脚本复现验证" })).toBeVisible();

    // Toggle allow_sandbox OFF, keep promote_findings ON
    const sandboxSwitch = within(dialog).getByRole("switch", { name: "允许沙箱验证" });
    const promoteSwitch = within(dialog).getByRole("switch", { name: "自动晋升验证发现" });
    expect(sandboxSwitch).toHaveAttribute("aria-checked", "true");
    expect(promoteSwitch).toHaveAttribute("aria-checked", "true");
    await user.click(sandboxSwitch);
    expect(sandboxSwitch).toHaveAttribute("aria-checked", "false");

    // Click preset quick-prompt
    await user.click(siblingPreset);
    await waitFor(() => expect(askSpy).toHaveBeenCalledTimes(1));
    expect(askSpy).toHaveBeenCalledWith("task-1", {
      question: "检查同 Controller 其他越权点",
      finding_id: undefined,
      file_path: "ruoyi-admin/SysUserController.java",
      line_start: 88,
      line_end: 95,
      allow_sandbox: false,
      promote_findings: true,
      thread_id: "thread-42",
    });

    // Renders assistant answer, tool calls, cited file:line link, and promoted finding
    expect(
      await within(dialog).findByText("发现同一 Controller 中 export 接口缺少 @RequiresPermissions 校验。"),
    ).toBeVisible();
    expect(within(dialog).getByText("trace_call_chain")).toBeVisible();
    expect(within(dialog).getByText("追踪 SysUserController -> export()")).toBeVisible();
    expect(within(dialog).getByText("SysUserController.export 垂直越权")).toBeVisible();
    expect(onFindingsPromoted).toHaveBeenCalledTimes(1);

    // Click cited file:line opens SourceCodeDrawer
    await user.click(
      within(dialog).getByRole("button", { name: "ruoyi-admin/SysUserController.java:145-152" }),
    );
    expect(onOpenSource).toHaveBeenCalledWith({
      filePath: "ruoyi-admin/SysUserController.java",
      lineStart: 145,
      lineEnd: 152,
    });

    // Click promoted finding jumps to finding
    await user.click(within(dialog).getByRole("button", { name: "查看漏洞" }));
    expect(onSelectFinding).toHaveBeenCalledWith("f-promoted-99");
  });

  it("shows error feedback and preserves draft when askAuditCopilot fails", async () => {
    const user = userEvent.setup();
    vi.spyOn(interactiveApi, "getAuditCopilotHistory").mockResolvedValue({ messages: [] });
    vi.spyOn(interactiveApi, "askAuditCopilot").mockRejectedValue(
      new Error("Copilot LLM endpoint unavailable"),
    );
    const toastError = vi.spyOn(toast, "error").mockImplementation(() => "");

    render(<AuditCopilotDrawer taskId="task-1" open onClose={vi.fn()} />);

    const input = await screen.findByLabelText("向 Copilot 提问");
    await user.type(input, "验证反序列化链");
    await user.click(screen.getByRole("button", { name: "发送" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("Copilot LLM endpoint unavailable");
    expect(toastError).toHaveBeenCalledWith("Copilot LLM endpoint unavailable");
    expect(input).toHaveValue("验证反序列化链");
  });
});

describe("AgentAudit workbench Copilot & SourceCodeDrawer integration", () => {
  it("toggles Copilot drawer, opens SourceCodeDrawer from StageArchitectView file:line ref, and chains Ask Copilot", async () => {
    const user = userEvent.setup();
    vi.mocked(agentTasksApi.getAgentTask).mockResolvedValue(
      task({
        current_phase: "architect",
        status: "completed",
        repo_stats: {
          project_map: {
            source: "architect",
            system_overview: "Spring Boot + Shiro 后台系统",
            roles_and_identities: [
              {
                role: "admin",
                summary: "管理员权限",
                evidence_refs: ["ruoyi-admin/ShiroConfig.java:88"],
              },
            ],
            trust_boundaries: [
              {
                title: "Shiro 过滤器放行路径",
                detail: "/common/download 处于匿名边界",
                file_path: "ruoyi-framework/ShiroConfig.java",
                line: 102,
              },
            ],
            security_controls: [
              {
                name: "ShiroFilterFactoryBean",
                category: "authz",
                scope: "global",
                file_path: "ruoyi-framework/ShiroConfig.java",
                line: 74,
                status: "verified",
              },
            ],
          },
        },
      }),
    );
    vi.mocked(agentTasksApi.getAgentFindings).mockResolvedValue([
      finding({ id: "f-shiro", title: "Shiro 匿名下载路径绕过", critic_verdict: "accepted" }),
    ]);

    const fetchSourceSpy = vi
      .spyOn(interactiveApi, "fetchTaskSourceFile")
      .mockResolvedValue(sampleSourceFile);
    const historySpy = vi
      .spyOn(interactiveApi, "getAuditCopilotHistory")
      .mockResolvedValue({ thread_id: "t-1", messages: [] });
    const askSpy = vi.spyOn(interactiveApi, "askAuditCopilot").mockResolvedValue({
      thread_id: "t-1",
      answer: "已核验 ShiroConfig.java:102 放行规则存在路径遍历风险。",
      tool_calls: [],
      cited_locations: [
        { file_path: "ruoyi-framework/ShiroConfig.java", line_start: 102, line_end: 102 },
      ],
      promoted_findings: [],
      created_at: "2026-01-01T00:02:00Z",
    });

    render(
      <MemoryRouter
        initialEntries={["/agent-audit/task"]}
        future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
      >
        <Routes>
          <Route path="/agent-audit/:taskId" element={<AgentAuditPage />} />
        </Routes>
      </MemoryRouter>,
    );

    // 1. Toggle Copilot drawer from workbench toolbar
    const copilotToggle = await screen.findByRole("button", { name: "Copilot" });
    expect(copilotToggle).toHaveAttribute("aria-expanded", "false");
    await user.click(copilotToggle);
    expect(copilotToggle).toHaveAttribute("aria-expanded", "true");
    expect(await screen.findByRole("dialog", { name: "审计 Copilot" })).toBeVisible();
    await waitFor(() => expect(historySpy).toHaveBeenCalledWith("task", expect.any(AbortSignal)));

    // Close Copilot via Escape
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "审计 Copilot" })).toBeNull());

    // 2. Click clickable file:line in StageArchitectView -> opens SourceCodeDrawer
    const boundaryLink = screen.getByRole("button", { name: "ruoyi-framework/ShiroConfig.java:102" });
    await user.click(boundaryLink);

    const sourceDialog = await screen.findByRole("dialog", { name: "源码预览" });
    expect(sourceDialog).toBeVisible();
    await waitFor(() =>
      expect(fetchSourceSpy).toHaveBeenCalledWith(
        "task",
        "ruoyi-framework/ShiroConfig.java",
        77,
        197,
        expect.any(AbortSignal),
      ),
    );

    // 3. Click "向 Copilot 追问这段代码" -> opens AuditCopilotDrawer with attached source context
    await user.click(within(sourceDialog).getByRole("button", { name: "向 Copilot 追问这段代码" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "源码预览" })).toBeNull());

    const copilotDialog = await screen.findByRole("dialog", { name: "审计 Copilot" });
    expect(within(copilotDialog).getByText("上下文：ruoyi-framework/ShiroConfig.java:102")).toBeVisible();

    // Ask via preset -> sends attached file_path & line_start
    await user.click(within(copilotDialog).getByRole("button", { name: "分析能否组合提权" }));
    await waitFor(() => expect(askSpy).toHaveBeenCalledTimes(1));
    expect(askSpy).toHaveBeenCalledWith(
      "task",
      expect.objectContaining({
        question: "分析能否组合提权",
        file_path: "ruoyi-framework/ShiroConfig.java",
        line_start: 102,
        line_end: 102,
      }),
    );

    // 4. Click cited file:line inside Copilot -> opens SourceCodeDrawer on top; Escape closes ONLY SourceCodeDrawer first
    await user.click(
      within(copilotDialog).getByRole("button", { name: "ruoyi-framework/ShiroConfig.java:102" }),
    );
    expect(await screen.findByRole("dialog", { name: "源码预览" })).toBeVisible();

    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "源码预览" })).toBeNull());
    expect(screen.getByRole("dialog", { name: "审计 Copilot" })).toBeVisible();
  });
});
