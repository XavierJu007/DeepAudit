import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import i18n from "@/i18n";
import zhAgent from "@/i18n/locales/zh/agent";
import enAgent from "@/i18n/locales/en/agent";
import * as api from "@/shared/api/agentTasks";
import { api as projects } from "@/shared/api/database";
import type { Project } from "@/shared/types";
import { finding, task, treeNodes } from "./fixtures";
import AgentAuditPage from "../index";
import { StagePipelineHeader } from "../components/StagePipelineHeader";
import { LiveActivityRail, translateToolCall } from "../components/LiveActivityRail";
import { emptyTrace, reduceTrace } from "../trace";

vi.mock("@/shared/context/AuthContext", () => ({
  useAuth: () => ({ user: { id: "me", role: "member" } }),
}));
vi.mock("@/shared/api/database", () => ({
  api: { getProjectById: vi.fn() },
}));
vi.mock("@/shared/api/agentTasks", async (importOriginal) => ({
  ...(await importOriginal<typeof api>()),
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

function renderStageWorkbench(initialPath = "/agent-audit/task") {
  return render(
    <MemoryRouter
      initialEntries={[initialPath]}
      future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
    >
      <Routes>
        <Route path="/agent-audit/:taskId" element={<AgentAuditPage />} />
      </Routes>
    </MemoryRouter>,
  );
}

function makeRichRepoStats(): api.AgentTaskRepoStats {
  return {
    scan_breakdown: {
      files_scanned: 412,
      entrypoints_total: 86,
      entrypoint_dir_count: 14,
      entrypoint_dirs: [
        { dir: "ruoyi-admin/src/main/java/controller", count: 38 },
        { dir: "ruoyi-quartz/src/main/java/controller", count: 16 },
      ],
      dangerous_ops_total: 29,
      dangerous_op_categories: 5,
      dangerous_ops: [
        { name: "MyBatis ${} 动态拼接", category: "sqli", count: 12 },
        { name: "Quartz 反射任务调度", category: "rce", count: 7 },
      ],
      signal_rules: [
        {
          rule_id: "java.mybatis.dollar_concat",
          label: "MyBatis XML ${} raw interpolation",
          files_count: 6,
          hits: 12,
          triaged: 9,
        },
        {
          rule_id: "java.quartz.invoke_target",
          label: "Unrestricted Quartz reflection invoke",
          files_count: 2,
          hits: 4,
          triaged: 4,
        },
      ],
    },
    project_map: {
      source: "architect",
      system_overview: "Spring Boot + Shiro + MyBatis 后台管理系统，共 412 个源码文件。",
      modules: [
        { name: "ruoyi-admin", files_count: 190, entrypoints_count: 38 },
        { name: "ruoyi-quartz", files_count: 42, entrypoints_count: 16 },
      ],
      roles_and_identities: [
        {
          role: "admin",
          summary: "后台管理员，可访问定时任务与代码生成模块",
          evidence_refs: ["ruoyi-admin/ShiroConfig.java:88"],
        },
      ],
      trust_boundaries: [
        {
          title: "Shiro 过滤器放行路径",
          detail: "/common/download 与登录端点处于匿名边界",
          file_path: "ruoyi-framework/ShiroConfig.java",
          line: 102,
        },
      ],
      crown_jewels: {
        data_and_storage: [
          {
            label: "sys_user / sys_job 表",
            detail: "存有管理员凭据与反射任务表达式",
            evidence_refs: ["sql/ry_2025.sql:12"],
          },
        ],
        credentials_and_secrets: [
          {
            label: "JWT / Shiro CipherKey (已脱敏)",
            detail: "cipherKey=****REDACTED****",
            evidence_refs: ["application.yml:44"],
          },
        ],
      },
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
    entrypoint_reconciliation: {
      scanned_count: 86,
      added_from_code: 5,
      removed_non_entrypoints: 11,
      final_audit_count: 80,
      added_items: ["POST /monitor/job/run"],
      removed_items: ["HealthCheckBean.ping"],
    },
    high_risk_flows: [
      "定时任务 invokeTarget 参数 → JobInvokeUtil 反射执行任意类方法",
      "代码生成器表单字段 → MyBatis ${} 拼接执行 SQL",
    ],
    stage_telemetry: {
      eta_seconds: 5400,
      last_progress_at: new Date().toISOString(),
      critic_funnel: {
        candidates: 8,
        hard_gate_passed: 6,
        accepted: 4,
        downgraded: 1,
        rejected_fp: 2,
        arbitrated: 1,
      },
      verification_breakdown: {
        tier_a_poc: 1,
        tier_b_script: 1,
        tier_c_static: 2,
        unverified: 1,
        dual_proof_verified: 1,
      },
    },
  };
}

function makeTraceHook(events: Partial<api.AgentEvent>[]) {
  const state = reduceTrace(emptyTrace(), events);
  return {
    journal: {
      getSnapshot: () => state,
      subscribe: () => () => {},
      append: vi.fn(),
      prepend: vi.fn(async () => []),
    },
    rows: state.rows,
    connection: "history" as const,
    error: null,
    retry: vi.fn(),
    hasEarlierHistory: false,
    loadingEarlier: false,
    earlierError: null,
    loadEarlier: vi.fn(async () => false),
  };
}

beforeEach(async () => {
  vi.resetAllMocks();
  await act(() => i18n.changeLanguage("zh"));
  vi.mocked(projects.getProjectById).mockResolvedValue(project);
  vi.mocked(api.getAgentFindingReviews).mockResolvedValue([]);
  vi.mocked(api.getAgentTask).mockResolvedValue(
    task({
      current_phase: "baseline",
      status: "running",
      completed_at: null,
      slices_total: 8,
      slices_completed: 2,
      repo_stats: makeRichRepoStats(),
    }),
  );
  vi.mocked(api.getAgentFindings).mockResolvedValue([
    finding({
      id: "f-rce",
      severity: "critical",
      title: "Quartz 定时任务反射 RCE",
      file_path: "ruoyi-quartz/src/main/java/controller/SysJobController.java",
      line_start: 92,
      line_end: 98,
      critic_verdict: "accepted",
      critic_reasoning: "未校验反射目标包名",
      verification_tier: "tier_c_static",
      hard_gate_passed: true,
    }),
    finding({
      id: "f-fp",
      severity: "medium",
      title: "已过滤的静态误报",
      file_path: "ruoyi-admin/src/main/java/SafeController.java",
      line_start: 15,
      critic_verdict: "rejected_fp",
      critic_reasoning: "白名单校验拦截了非法输入",
      counter_evidence: [{ check: "AllowlistValidator" }],
      verification_tier: "unverified",
      hard_gate_passed: true,
    }),
  ]);
  vi.mocked(api.getAgentTree).mockResolvedValue({
    task_id: "task",
    root_agent_id: "orch-1",
    total_agents: 4,
    running_agents: 1,
    completed_agents: 3,
    failed_agents: 0,
    total_findings: 2,
    nodes: treeNodes([
      {
        agent_id: "orch-1",
        agent_name: "Orchestrator",
        role: "orchestrator",
        children: [
          { agent_id: "arch-1", agent_name: "Architect", role: "architect", status: "completed" },
          { agent_id: "hunter-1", agent_name: "Quartz Hunter", role: "hunter", status: "running", slice_id: "s-1", tool_calls: 14 },
          { agent_id: "critic-1", agent_name: "Critic", role: "critic", status: "completed" },
        ],
      },
    ]),
  });
  vi.mocked(api.getAgentSlices).mockResolvedValue([
    {
      id: "s-1",
      task_id: "task",
      slice_key: "quartz_job",
      slice_type: "entrypoint_module",
      title: "定时任务调度入口",
      priority: "P0",
      target_files: ["ruoyi-quartz/src/main/java/controller/SysJobController.java"],
      entry_points: ["POST /monitor/job/add"],
      signal_ids: ["sig-1"],
      status: "running",
      assigned_agent_id: "hunter-1",
      findings_count: 1,
      duration_ms: 12000,
    },
    {
      id: "s-2",
      task_id: "task",
      slice_key: "variant_mybatis",
      slice_type: "variant_expansion",
      title: "MyBatis 变体扩扫",
      priority: "P1",
      target_files: ["ruoyi-system/src/main/resources/mapper/SysUserMapper.xml"],
      entry_points: [],
      signal_ids: [],
      status: "completed",
      assigned_agent_id: "hunter-1",
      findings_count: 0,
      duration_ms: 8000,
    },
  ]);
  vi.mocked(api.getAgentSignals).mockResolvedValue([
    {
      id: "sig-1",
      task_id: "task",
      tool_name: "offline_db",
      rule_id: "java.quartz.invoke_target",
      cwe_id: "CWE-94",
      severity: "high",
      file_path: "ruoyi-quartz/src/main/java/controller/SysJobController.java",
      line_start: 92,
      line_end: 98,
      message: "Unrestricted Quartz reflection invoke",
      snippet: null,
      cluster_key: "quartz",
      triage_status: "confirmed",
      linked_finding_id: "f-rce",
    },
  ]);
  vi.mocked(api.getAgentBlackboard).mockResolvedValue([
    {
      id: "note-1",
      task_id: "task",
      note_type: "defense_primitive",
      note_key: "ShiroFilterFactoryBean",
      payload: { name: "ShiroFilterFactoryBean", category: "authz", file_path: "ShiroConfig.java", line: 74 },
      author_agent_id: "arch-1",
      created_at: "2026-01-01T00:01:00Z",
    },
  ]);
  vi.mocked(api.getAgentEvents).mockResolvedValue([
    {
      id: "ev-1",
      task_id: "task",
      event_type: "tool_call",
      agent_id: "hunter-1",
      phase: "hunting",
      sequence: 1,
      message: null,
      tool_name: "read_code",
      tool_input: { file_path: "ruoyi-quartz/src/main/java/controller/SysJobController.java", start_line: 1, end_line: 120 },
      tool_duration_ms: 15,
      finding_id: null,
      timestamp: "2026-01-01T14:32:00Z",
    },
    {
      id: "ev-2",
      task_id: "task",
      event_type: "tool_result",
      agent_id: "hunter-1",
      phase: "hunting",
      sequence: 2,
      message: null,
      tool_name: "code_search",
      tool_input: { query: "invokeTarget" },
      tool_output: { matches: [{ file: "a.java" }, { file: "b.java" }] },
      tool_duration_ms: 20,
      finding_id: null,
      timestamp: "2026-01-01T14:33:00Z",
    },
    {
      id: "ev-3",
      task_id: "task",
      event_type: "tool_result",
      agent_id: "arch-1",
      phase: "architect",
      sequence: 3,
      message: null,
      tool_name: "blackboard_ops",
      tool_input: { action: "record_defense", defense_primitive: { name: "ShiroFilter" } },
      tool_output: "Recorded defense.",
      tool_duration_ms: 10,
      finding_id: null,
      timestamp: "2026-01-01T14:31:00Z",
    },
  ]);
  vi.mocked(api.streamAgentEvents).mockImplementation(async function* (_id, _after, signal, onOpen) {
    onOpen?.();
    await new Promise((resolve) => signal?.addEventListener("abort", resolve, { once: true }));
  });
});

afterEach(async () => {
  cleanup();
  await act(() => i18n.changeLanguage("zh"));
});

describe("6-stage native workbench", () => {
  it("opens v2 tasks in the 6-stage workbench by default and switches cleanly across all 6 stages", async () => {
    const user = userEvent.setup();
    renderStageWorkbench("/agent-audit/task");

    const pipelineNav = await screen.findByRole("navigation", { name: "审计阶段" });
    const stageButtons = within(pipelineNav).getAllByRole("button");
    expect(stageButtons.map((btn) => btn.getAttribute("data-stage"))).toEqual([
      "baseline",
      "architect",
      "hunting",
      "critic",
      "verification",
      "reporting",
    ]);

    // Default active stage follows task.current_phase ("baseline")
    expect(await screen.findByText("扫了 412 个文件")).toBeVisible();
    expect(screen.getByText("java.mybatis.dollar_concat")).toBeVisible();
    expect(screen.getByText("MyBatis ${} 动态拼接")).toBeVisible();

    // Switch to Architect
    await user.click(within(pipelineNav).getByRole("button", { name: /架构建模/ }));
    expect(await screen.findByText("入口对账")).toBeVisible();
    expect(screen.getByText("项目安全地图")).toBeVisible();
    expect(screen.getByText(/Spring Boot \+ Shiro \+ MyBatis/)).toBeVisible();

    // Switch to Hunting
    await user.click(within(pipelineNav).getByRole("button", { name: /并行狩猎/ }));
    expect(await screen.findByText("审计切片矩阵")).toBeVisible();
    expect(screen.getByText("变体扩扫")).toBeVisible();
    expect(screen.getByText("Quartz Hunter")).toBeVisible();

    // Switch to Critic
    await user.click(within(pipelineNav).getByRole("button", { name: /对抗复核/ }));
    expect(await screen.findByText("对抗复核漏斗")).toBeVisible();
    expect(screen.getByText("已过滤的静态误报")).toBeVisible();

    // Switch to Verification
    await user.click(within(pipelineNav).getByRole("button", { name: /独立验证/ }));
    expect(await screen.findByText("验证分层统计")).toBeVisible();
    expect(screen.getByText("Tier C · 静态模板")).toBeVisible();

    // Switch to Reporting
    await user.click(within(pipelineNav).getByRole("button", { name: /汇总定级/ }));
    expect(await screen.findByRole("region", { name: "安全定级总览" })).toBeVisible();
    expect(screen.getByText("全部漏洞与证据链")).toBeVisible();

    // Clicking a finding in LiveActivityRail from another stage jumps back to Reporting & focuses it
    await user.click(within(pipelineNav).getByRole("button", { name: /基线侦察/ }));
    const railReported = screen.getByRole("region", { name: "已报出漏洞列表" });
    await user.click(within(railReported).getByRole("button", { name: /Quartz 定时任务反射 RCE/ }));
    expect(await screen.findByRole("region", { name: "安全定级总览" })).toBeVisible();
    expect(screen.getByText("全部漏洞与证据链")).toBeVisible();
  });

  it("softens skipped architect/critic/verification stages in quick audit profile", async () => {
    vi.mocked(api.getAgentTask).mockResolvedValue(
      task({
        audit_profile: "quick",
        current_phase: "hunting",
        status: "running",
        completed_at: null,
        repo_stats: makeRichRepoStats(),
      }),
    );

    renderStageWorkbench("/agent-audit/task");
    const nav = await screen.findByRole("navigation", { name: "审计阶段" });

    for (const stage of ["architect", "critic", "verification"]) {
      const btn = nav.querySelector(`button[data-stage="${stage}"]`);
      expect(btn).toHaveAttribute("data-stage-skipped", "true");
      expect(btn).toHaveAttribute("data-stage-status", "skipped");
    }
    for (const stage of ["baseline", "hunting", "reporting"]) {
      const btn = nav.querySelector(`button[data-stage="${stage}"]`);
      expect(btn).not.toHaveAttribute("data-stage-skipped");
    }
  });

  it("falls back gracefully for historical v2 tasks without scan_breakdown, project_map, or stage_telemetry", async () => {
    const user = userEvent.setup();
    vi.mocked(api.getAgentTask).mockResolvedValue(
      task({
        status: "completed",
        current_phase: "baseline",
        repo_stats: null,
        attack_surface_summary: null,
        total_files: 35,
        indexed_files: 35,
        slices_total: 2,
        slices_completed: 2,
        signals_total: 1,
        signals_triaged: 1,
      }),
    );

    renderStageWorkbench("/agent-audit/task");
    // Baseline derives files_scanned, signal_rules, and entry dirs from task + signals + slices
    expect(await screen.findByText("扫了 35 个文件")).toBeVisible();
    expect(within(screen.getByRole("table")).getByText("java.quartz.invoke_target")).toBeVisible();
    expect(screen.getByText("ruoyi-quartz/src/main/java/controller")).toBeVisible();

    // Architect falls back to slices + blackboard defense notes without crashing
    const nav = screen.getByRole("navigation", { name: "审计阶段" });
    await user.click(within(nav).getByRole("button", { name: /架构建模/ }));
    expect(await screen.findByText("ShiroFilterFactoryBean")).toBeVisible();

    // Critic & Verification derive breakdowns directly from findings[]
    await user.click(within(nav).getByRole("button", { name: /对抗复核/ }));
    expect(await screen.findByText("对抗复核漏斗")).toBeVisible();
    await user.click(within(nav).getByRole("button", { name: /独立验证/ }));
    expect(await screen.findByText("验证分层统计")).toBeVisible();
  });

  it("toggles cleanly between 6-stage view and Engineer Debug View preserving raw LiveTrace, ExecutionTree, and SignalsPanel", async () => {
    const user = userEvent.setup();
    vi.mocked(api.getAgentTask).mockResolvedValue(
      task({
        status: "completed",
        current_phase: "reporting",
        repo_stats: makeRichRepoStats(),
      }),
    );

    renderStageWorkbench("/agent-audit/task");
    expect(await screen.findByRole("region", { name: "安全定级总览" })).toBeVisible();

    // 1-click toggle into Engineer Debug View
    await user.click(screen.getByRole("button", { name: /调试视图/ }));
    expect(await screen.findByRole("tab", { name: "实时执行流" })).toBeVisible();
    expect(screen.getByRole("tab", { name: "攻击面与安全黑板" })).toBeVisible();
    expect(screen.getByRole("tab", { name: "SAST 信号消化池" })).toBeVisible();
    expect(screen.getByRole("tab", { name: "Agent 执行树" })).toBeVisible();

    // Verify SignalsPanel is interactive in Debug View
    await user.click(screen.getByRole("tab", { name: "SAST 信号消化池" }));
    expect(await screen.findByText("Unrestricted Quartz reflection invoke")).toBeVisible();

    // 1-click toggle back to 6-stage overview
    await user.click(screen.getByRole("button", { name: /阶段全景/ }));
    expect(await screen.findByRole("navigation", { name: "审计阶段" })).toBeVisible();
    expect(await screen.findByRole("region", { name: "安全定级总览" })).toBeVisible();
  });

  it("keeps historical v1 tasks in read-only legacy view without showing v2 stage pipeline", async () => {
    vi.mocked(api.getAgentTask).mockResolvedValue(task({ engine_version: "v1", status: "completed" }));
    renderStageWorkbench("/agent-audit/task");
    expect(await screen.findByText("历史 v1 记录 (只读)")).toBeVisible();
    expect(screen.getByRole("tab", { name: "实时执行流" })).toBeVisible();
    expect(screen.queryByRole("button", { name: /阶段全景/ })).toBeNull();
  });
});

describe("LiveActivityRail", () => {
  it("renders clickable active findings ticker, role-grouped human-readable actions, and jumps to Debug View", async () => {
    const user = userEvent.setup();
    const onSelectFinding = vi.fn();
    const onOpenDebugTrace = vi.fn();
    const traceHook = makeTraceHook([
      {
        id: "e1",
        event_type: "tool_call",
        agent_id: "hunter-1",
        tool_name: "read_code",
        tool_input: { file_path: "src/controller/SysJobController.java", start_line: 1, end_line: 120 },
        sequence: 1,
        timestamp: "2026-01-01T14:30:00Z",
      },
      {
        id: "e2",
        event_type: "tool_result",
        agent_id: "hunter-1",
        tool_name: "code_search",
        tool_input: { query: "invokeTarget" },
        tool_output: { matches: [1, 2, 3] },
        sequence: 2,
        timestamp: "2026-01-01T14:31:00Z",
      },
      {
        id: "e3",
        event_type: "tool_result",
        agent_id: "hunter-1",
        tool_name: "trace_call_chain",
        tool_input: { symbol_name: "JobInvokeUtil.invokeMethod" },
        sequence: 3,
        timestamp: "2026-01-01T14:32:00Z",
      },
      {
        id: "e4",
        event_type: "tool_result",
        agent_id: "arch-1",
        tool_name: "blackboard_ops",
        tool_input: { action: "record_defense", defense_primitive: { name: "ShiroFilter" } },
        sequence: 4,
        timestamp: "2026-01-01T14:29:00Z",
      },
      {
        id: "e5",
        event_type: "tool_result",
        agent_id: "verif-1",
        tool_name: "sandbox_http",
        tool_input: { method: "POST", path: "/monitor/job/add" },
        sequence: 5,
        timestamp: "2026-01-01T14:35:00Z",
      },
    ]);

    const nodes = treeNodes([
      { agent_id: "arch-1", agent_name: "Architect", role: "architect" },
      { agent_id: "hunter-1", agent_name: "Quartz Hunter", role: "hunter" },
      { agent_id: "verif-1", agent_name: "Verifier", role: "verifier" },
    ]);

    const activeFinding = finding({
      id: "f-active",
      severity: "critical",
      title: "Quartz 定时任务反射 RCE",
      file_path: "ruoyi-quartz/controller/SysJobController.java",
      line_start: 92,
      critic_verdict: "accepted",
    });
    const rejectedFinding = finding({
      id: "f-rejected",
      severity: "low",
      title: "应被隐藏的误报",
      critic_verdict: "rejected_fp",
    });

    render(
      <LiveActivityRail
        task={task({ status: "running", current_phase: "hunting", tool_calls_count: 5 })}
        findings={[activeFinding, rejectedFinding]}
        trace={traceHook}
        treeNodes={nodes}
        isRunning
        onSelectFinding={onSelectFinding}
        onOpenDebugTrace={onOpenDebugTrace}
      />,
    );

    // Top section filters out rejected_fp and renders clickable active finding
    const reportedSection = screen.getByRole("region", { name: "已报出漏洞列表" });
    expect(within(reportedSection).getByText("已报出 1 条")).toBeVisible();
    expect(within(reportedSection).queryByText("应被隐藏的误报")).toBeNull();
    expect(within(reportedSection).getByText("controller/SysJobController.java:92")).toBeVisible();
    await user.click(within(reportedSection).getByRole("button", { name: /Quartz 定时任务反射 RCE/ }));
    expect(onSelectFinding).toHaveBeenCalledWith("f-active");

    // Bottom section groups by ShadowLens real roles & translates tool calls cleanly
    const activitySection = screen.getByRole("region", { name: "按角色分组的实时动态" });
    expect(within(activitySection).getByText("狩猎员")).toBeVisible();
    expect(within(activitySection).getByText("架构师")).toBeVisible();
    expect(within(activitySection).getByText("验证员")).toBeVisible();
    expect(within(activitySection).getByText("读 controller/SysJobController.java:1-120")).toBeVisible();
    expect(within(activitySection).getByText("搜 invokeTarget · 3 处")).toBeVisible();
    expect(within(activitySection).getByText("追踪调用链 JobInvokeUtil.invokeMethod")).toBeVisible();
    expect(within(activitySection).getByText("记录防御原语 · ShiroFilter")).toBeVisible();
    expect(within(activitySection).getByText("本地验证 · POST /monitor/job/add")).toBeVisible();
    expect(within(activitySection).getByText("正在并行狩猎…")).toBeVisible();
    expect(activitySection.textContent).not.toContain("[object Object]");
    expect(activitySection.textContent).not.toContain('{"file_path"');

    // Jump to Debug View LiveTrace
    await user.click(within(activitySection).getByRole("button", { name: "原始执行流" }));
    expect(onOpenDebugTrace).toHaveBeenCalledTimes(1);
  });

  it("translates all ShadowLens core tools cleanly in both ZH and EN without leaking raw JSON", async () => {
    await act(() => i18n.changeLanguage("zh"));
    expect(
      translateToolCall({
        name: "read_code",
        input: JSON.stringify({ file_path: "a/b/Auth.java", start_line: 10, end_line: 45 }),
        output: "",
      }),
    ).toBe("读 b/Auth.java:10-45");
    expect(
      translateToolCall({
        name: "symbol_nav",
        input: JSON.stringify({ action: "find_references", symbol_name: "execSql" }),
        output: "",
      }),
    ).toBe("查引用 execSql");
    expect(
      translateToolCall({
        name: "query_signals",
        input: JSON.stringify({ cwe_id: "CWE-89" }),
        output: "",
      }),
    ).toBe("查询扫描线索 · CWE-89");
    expect(
      translateToolCall({
        name: "submit_candidate_finding",
        input: JSON.stringify({ title: "SQLi in orderBy" }),
        output: "",
      }),
    ).toBe("提交发现 · SQLi in orderBy");
    expect(
      translateToolCall({
        name: "sandbox_exec",
        input: JSON.stringify({ test_path: "tests/test_sqli.py" }),
        output: "",
      }),
    ).toBe("沙箱执行 · tests/test_sqli.py");

    await act(() => i18n.changeLanguage("en"));
    expect(
      translateToolCall({
        name: "read_code",
        input: JSON.stringify({ file_path: "a/b/Auth.java", start_line: 10, end_line: 45 }),
        output: "",
      }),
    ).toBe("Read b/Auth.java:10-45");
    expect(
      translateToolCall({
        name: "code_search",
        input: JSON.stringify({ query: "exec" }),
        output: JSON.stringify({ total: 4 }),
      }),
    ).toBe("Search exec · 4 matches");
  });
});

describe("StagePipelineHeader ETA formatting", () => {
  it("formats calculating, hours+minutes, and completed ETAs in ZH and EN", async () => {
    const { rerender } = render(
      <StagePipelineHeader
        task={task({
          status: "running",
          current_phase: "baseline",
          completed_at: null,
          slices_total: 4,
          slices_completed: 0,
          repo_stats: { stage_telemetry: { eta_seconds: null, critic_funnel: { candidates: 0, hard_gate_passed: 0, accepted: 0, downgraded: 0, rejected_fp: 0, arbitrated: 0 }, verification_breakdown: { tier_a_poc: 0, tier_b_script: 0, tier_c_static: 0, unverified: 0, dual_proof_verified: 0 } } },
        })}
        findings={[]}
        activeStage="baseline"
        onSelectStage={vi.fn()}
        isRunning
        viewMode="stages"
        onToggleViewMode={vi.fn()}
      />,
    );
    expect(screen.getByText("计算中…")).toBeVisible();

    rerender(
      <StagePipelineHeader
        task={task({
          status: "running",
          current_phase: "hunting",
          completed_at: null,
          slices_total: 8,
          slices_completed: 3,
          repo_stats: makeRichRepoStats(),
        })}
        findings={[]}
        activeStage="hunting"
        onSelectStage={vi.fn()}
        isRunning
        viewMode="stages"
        onToggleViewMode={vi.fn()}
      />,
    );
    expect(screen.getByText("约 1 小时 30 分")).toBeVisible();

    rerender(
      <StagePipelineHeader
        task={task({
          status: "completed",
          current_phase: "reporting",
          repo_stats: makeRichRepoStats(),
        })}
        findings={[]}
        activeStage="reporting"
        onSelectStage={vi.fn()}
        isRunning={false}
        viewMode="stages"
        onToggleViewMode={vi.fn()}
      />,
    );
    expect(screen.getAllByText("已完成").length).toBeGreaterThanOrEqual(1);

    await act(() => i18n.changeLanguage("en"));
    rerender(
      <StagePipelineHeader
        task={task({
          status: "running",
          current_phase: "hunting",
          completed_at: null,
          slices_total: 8,
          slices_completed: 3,
          repo_stats: makeRichRepoStats(),
        })}
        findings={[]}
        activeStage="hunting"
        onSelectStage={vi.fn()}
        isRunning
        viewMode="stages"
        onToggleViewMode={vi.fn()}
      />,
    );
    expect(screen.getByText("~1h 30m")).toBeVisible();
  });
});

describe("ZH/EN i18n parity for 6-stage workbench", () => {
  it("keeps 100% identical non-empty keys in zh/agent.ts and en/agent.ts", () => {
    const zhKeys = Object.keys(zhAgent).sort();
    const enKeys = Object.keys(enAgent).sort();
    expect(zhKeys).toEqual(enKeys);
    for (const key of zhKeys) {
      expect(zhAgent[key as keyof typeof zhAgent]).toBeTruthy();
      expect(enAgent[key as keyof typeof enAgent]).toBeTruthy();
    }
  });
});
