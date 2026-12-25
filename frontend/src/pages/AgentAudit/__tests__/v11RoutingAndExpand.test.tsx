import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { toast } from "sonner";
import i18n from "@/i18n";
import zhAgent from "@/i18n/locales/zh/agent";
import enAgent from "@/i18n/locales/en/agent";
import { RoleModelRoutingCard } from "@/components/settings/RoleModelRoutingCard";
import CreateAgentTaskDialog from "@/components/agent/CreateAgentTaskDialog";
import { StageHuntingView } from "../components/StageExecutionViews";
import * as agentTasksApi from "@/shared/api/agentTasks";
import { api as userConfigApi } from "@/shared/api/database";
import { api as taskFormApi } from "@/shared/config/database";
import { apiClient } from "@/shared/api/serverClient";
import { MODEL_ROUTING_ROLES, type UserConfigResponse } from "@/shared/api/llmConfig";
import { task } from "./fixtures";

vi.mock("@/shared/context/AuthContext", () => ({
  useAuth: () => ({ isAdmin: false, user: { id: "owner", role: "member" } }),
}));

beforeEach(async () => {
  await act(() => i18n.changeLanguage("zh"));
  HTMLElement.prototype.scrollIntoView ??= () => {};
});

afterEach(async () => {
  cleanup();
  vi.restoreAllMocks();
  await act(() => i18n.changeLanguage("zh"));
});

describe("RoleModelRoutingCard", () => {
  it("renders all 6 roles defaulting to inherit primary, edits overrides with masked apiKey, and toggles Dual-Critic & Security Memory", async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();
    const onSave = vi.fn().mockResolvedValue(undefined);
    const toastSuccess = vi.spyOn(toast, "success").mockImplementation(() => "");

    render(
      <RoleModelRoutingCard
        roleModels={{}}
        dualCriticHighSeverity
        enableProjectSecurityMemory
        primaryProvider="openai"
        primaryModel="gpt-6.2-astra"
        onChange={onChange}
        onSave={onSave}
      />,
    );

    // All 6 roles render and default cleanly to Inherit primary
    for (const role of MODEL_ROUTING_ROLES) {
      const row = document.querySelector(`li[data-role="${role}"]`);
      expect(row).not.toBeNull();
      expect(row).toHaveAttribute("data-overridden", "false");
      expect(within(row as HTMLElement).getByText(/继承主模型/)).toBeVisible();
    }

    // Both global switches start checked
    const dualCriticSwitch = screen.getByRole("switch", {
      name: /高危双 Critic 并发投票/,
    });
    const memorySwitch = screen.getByRole("switch", {
      name: /跨版本项目安全记忆/,
    });
    expect(dualCriticSwitch).toHaveAttribute("aria-checked", "true");
    expect(memorySwitch).toHaveAttribute("aria-checked", "true");

    // Toggle Dual-Critic OFF and Security Memory OFF
    await user.click(dualCriticSwitch);
    expect(dualCriticSwitch).toHaveAttribute("aria-checked", "false");
    await user.click(memorySwitch);
    expect(memorySwitch).toHaveAttribute("aria-checked", "false");

    // Expand critic_secondary and fill provider, model, baseUrl, masked apiKey
    const secondaryRow = document.querySelector('li[data-role="critic_secondary"]') as HTMLElement;
    await user.click(within(secondaryRow).getByRole("button", { name: "覆盖配置" }));

    const providerTrigger = within(secondaryRow).getByRole("combobox", {
      name: /副复核员.*服务商/,
    });
    fireEvent.keyDown(providerTrigger, { key: "ArrowDown" });
    fireEvent.click(await screen.findByRole("option", { name: /Anthropic Claude/ }));

    const modelInput = within(secondaryRow).getByLabelText(/^副复核员 模型名称/);
    const baseUrlInput = within(secondaryRow).getByLabelText(/^副复核员 API Base URL/);
    const apiKeyInput = within(secondaryRow).getByLabelText(/^副复核员 API Key/, {
      selector: "input",
    });

    expect(apiKeyInput).toHaveAttribute("type", "password");
    fireEvent.change(modelInput, { target: { value: "claude-opus-5-5" } });
    fireEvent.change(baseUrlInput, { target: { value: "https://relay.example.com/v1" } });
    fireEvent.change(apiKeyInput, { target: { value: "sk-ant-secret-key" } });

    // Toggle API key visibility
    await user.click(within(secondaryRow).getByRole("button", { name: /显示.*API Key/ }));
    expect(apiKeyInput).toHaveAttribute("type", "text");
    await user.click(within(secondaryRow).getByRole("button", { name: /隐藏.*API Key/ }));
    expect(apiKeyInput).toHaveAttribute("type", "password");

    expect(secondaryRow).toHaveAttribute("data-overridden", "true");
    expect(within(secondaryRow).getByText(/已覆盖 · claude \/ claude-opus-5-5/)).toBeVisible();

    // Save emits sanitized payload
    await user.click(screen.getByRole("button", { name: "保存路由策略" }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect(onSave).toHaveBeenCalledWith({
      roleModels: {
        critic_secondary: {
          provider: "claude",
          model: "claude-opus-5-5",
          baseUrl: "https://relay.example.com/v1",
          apiKey: "sk-ant-secret-key",
        },
      },
      dualCriticHighSeverity: false,
      enableProjectSecurityMemory: false,
    });
    expect(toastSuccess).toHaveBeenCalled();

    // Reset role back to inherit clears override
    await user.click(within(secondaryRow).getByRole("button", { name: "恢复继承" }));
    expect(secondaryRow).toHaveAttribute("data-overridden", "false");
    expect(onChange).toHaveBeenLastCalledWith({
      roleModels: {},
      dualCriticHighSeverity: false,
      enableProjectSecurityMemory: false,
    });
  });

  it("loads and persists Settings config via userConfig API in standalone mode", async () => {
    const user = userEvent.setup();
    const initialConfig: UserConfigResponse = {
      id: "cfg-v11",
      user_id: "owner",
      created_at: "",
      llmConfig: {
        llmProvider: "deepseek",
        llmModel: "deepseek-v4-pro",
        roleModels: {
          verifier: { provider: "openai", model: "gpt-6.2-sol" },
        },
        dualCriticHighSeverity: true,
        enableProjectSecurityMemory: false,
      },
      otherConfig: {},
    };
    vi.spyOn(userConfigApi, "getLLMProviders").mockRejectedValue(new Error("offline"));
    vi.spyOn(userConfigApi, "getUserConfig").mockResolvedValue(initialConfig);
    const updateSpy = vi
      .spyOn(userConfigApi, "updateUserConfig")
      .mockImplementation(async patch => ({
        ...initialConfig,
        llmConfig: { ...initialConfig.llmConfig, ...patch.llmConfig },
      }));
    vi.spyOn(toast, "success").mockImplementation(() => "");

    render(<RoleModelRoutingCard />);

    const verifierRow = (await waitFor(() => {
      const el = document.querySelector('li[data-role="verifier"][data-overridden="true"]');
      expect(el).not.toBeNull();
      return el;
    })) as HTMLElement;
    expect(within(verifierRow).getByDisplayValue("gpt-6.2-sol")).toBeVisible();

    const memorySwitch = screen.getByRole("switch", { name: /跨版本项目安全记忆/ });
    expect(memorySwitch).toHaveAttribute("aria-checked", "false");
    await user.click(memorySwitch);

    await user.click(screen.getByRole("button", { name: "保存路由策略" }));
    await waitFor(() => expect(updateSpy).toHaveBeenCalledTimes(1));
    expect(updateSpy).toHaveBeenCalledWith({
      llmConfig: {
        roleModels: {
          verifier: { provider: "openai", model: "gpt-6.2-sol" },
        },
        dualCriticHighSeverity: true,
        enableProjectSecurityMemory: true,
      },
    });
  });
});

describe("CreateAgentTaskDialog v11 per-task options", () => {
  it("renders Dual-Critic (default true) and Force Full Re-audit (default false) toggles and submits overrides", async () => {
    const user = userEvent.setup();
    vi.spyOn(apiClient, "get").mockResolvedValue({ data: { items: [], total: 0 } });
    vi.spyOn(taskFormApi, "getAllProjects").mockResolvedValue([
      {
        id: "proj-1",
        name: "Demo",
        source_type: "repository",
        default_branch: "main",
        owner_id: "owner",
        repository_url: "https://example.test/demo.git",
        programming_languages: "Python",
        is_active: true,
        created_at: "",
        updated_at: "",
      },
    ]);
    vi.spyOn(taskFormApi, "getProjectBranches").mockResolvedValue({
      branches: ["main"],
      default_branch: "main",
    });

    const save = vi.fn().mockResolvedValue({ id: "task-v11-new" });
    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <CreateAgentTaskDialog open onOpenChange={vi.fn()} createStaticTask={save} />
      </MemoryRouter>,
    );

    const dualCriticCheckbox = await screen.findByRole("checkbox", { name: /高危双 Critic 投票/ });
    const forceReauditCheckbox = screen.getByRole("checkbox", {
      name: /强制全量重审（跳过安全记忆）/,
    });
    expect(dualCriticCheckbox).toBeChecked();
    expect(forceReauditCheckbox).not.toBeChecked();

    const projectSelect = screen.getByRole("combobox", { name: "项目" });
    await waitFor(() => expect(projectSelect).toBeEnabled());
    await user.click(projectSelect);
    await user.click(await screen.findByRole("option", { name: "Demo" }));
    await screen.findByText("main");

    await user.click(dualCriticCheckbox);
    await user.click(forceReauditCheckbox);
    expect(dualCriticCheckbox).not.toBeChecked();
    expect(forceReauditCheckbox).toBeChecked();

    await user.click(screen.getByRole("button", { name: "创建并启动审计" }));
    await waitFor(() => expect(save).toHaveBeenCalledTimes(1));
    expect(save).toHaveBeenCalledWith(
      expect.objectContaining({
        project_id: "proj-1",
        dual_critic_high_severity: false,
        force_full_reaudit: true,
      }),
    );
  });
});

describe("StageHuntingView skipped_scope vs skipped_budget and slice expansion", () => {
  const sampleSlices: agentTasksApi.AuditSlice[] = [
    {
      id: "slice-done-1",
      task_id: "task-v11",
      slice_key: "auth_controller",
      slice_type: "entrypoint_module",
      title: "认证控制器入口",
      priority: "P0",
      target_files: ["src/auth/AuthController.java"],
      entry_points: ["POST /login"],
      signal_ids: [],
      status: "completed",
      assigned_agent_id: "hunter-1",
      findings_count: 1,
      duration_ms: 9000,
    },
    {
      id: "slice-scope-1",
      task_id: "task-v11",
      slice_key: "p2_util_export",
      slice_type: "entrypoint_module",
      title: "报表导出工具切片",
      priority: "P2",
      target_files: ["src/util/ExportUtil.java", "src/util/CsvHelper.java"],
      entry_points: [],
      signal_ids: [],
      status: "skipped_scope",
      assigned_agent_id: null,
      findings_count: 0,
      duration_ms: null,
    },
    {
      id: "slice-budget-1",
      task_id: "task-v11",
      slice_key: "p1_legacy_xml",
      slice_type: "sink_cluster",
      title: "历史 XML 解析切片",
      priority: "P1",
      target_files: ["src/xml/LegacyParser.java"],
      entry_points: [],
      signal_ids: [],
      status: "skipped_budget",
      assigned_agent_id: null,
      findings_count: 0,
      duration_ms: null,
    },
  ];

  it("visually distinguishes skipped_scope from skipped_budget, allows multi-select, and invokes expandAgentTaskSlices with toast feedback", async () => {
    const user = userEvent.setup();
    const expandSpy = vi
      .spyOn(agentTasksApi, "expandAgentTaskSlices")
      .mockResolvedValue({
        task_id: "task-v11",
        expanded_slice_ids: ["slice-scope-1", "slice-budget-1"],
        status: "running",
      });
    const toastSuccess = vi.spyOn(toast, "success").mockImplementation(() => "");
    const onSlicesExpanded = vi.fn();

    render(
      <StageHuntingView
        task={task({ id: "task-v11", status: "completed", slices_total: 3, slices_completed: 1 })}
        slices={sampleSlices}
        treeNodes={[]}
        notes={[]}
        onSlicesExpanded={onSlicesExpanded}
      />,
    );

    // Separate visual groups for skipped_scope (档位跳过) vs skipped_budget (预算跳过)
    const scopeGroup = document.querySelector('[data-slice-group="skipped_scope"]') as HTMLElement;
    const budgetGroup = document.querySelector('[data-slice-group="skipped_budget"]') as HTMLElement;
    expect(scopeGroup).not.toBeNull();
    expect(budgetGroup).not.toBeNull();

    expect(within(scopeGroup).getByText("档位跳过")).toBeVisible();
    expect(within(scopeGroup).getByText("报表导出工具切片")).toBeVisible();
    expect(within(budgetGroup).getByText("预算跳过")).toBeVisible();
    expect(within(budgetGroup).getByText("历史 XML 解析切片")).toBeVisible();

    // Button disabled until at least 1 slice is selected
    const expandBtn = screen.getByRole("button", { name: "追加深挖选中切片" });
    expect(expandBtn).toBeDisabled();

    // Select both skipped_scope and skipped_budget slices
    await user.click(within(scopeGroup).getByRole("checkbox", { name: /报表导出工具切片/ }));
    expect(screen.getByRole("button", { name: "追加深挖选中切片 (1)" })).toBeEnabled();

    await user.click(within(budgetGroup).getByRole("checkbox", { name: /历史 XML 解析切片/ }));
    const activeBtn = screen.getByRole("button", { name: "追加深挖选中切片 (2)" });
    expect(activeBtn).toBeEnabled();

    // Click to expand selected slices
    await user.click(activeBtn);
    await waitFor(() => expect(expandSpy).toHaveBeenCalledTimes(1));
    expect(expandSpy).toHaveBeenCalledWith("task-v11", {
      slice_ids: ["slice-scope-1", "slice-budget-1"],
    });
    expect(toastSuccess).toHaveBeenCalledWith("已将 2 个切片加入追加深挖队列");
    expect(onSlicesExpanded).toHaveBeenCalledTimes(1);

    // Selection resets after success
    expect(screen.getByRole("button", { name: "追加深挖选中切片" })).toBeDisabled();
  });

  it("shows toast error feedback when expandAgentTaskSlices fails and posts to the exact endpoint", async () => {
    const postSpy = vi.spyOn(apiClient, "post").mockResolvedValue({
      data: { task_id: "task-99", expanded_slice_ids: ["s1"], status: "running" },
    });
    const res = await agentTasksApi.expandAgentTaskSlices("task-99", {
      slice_ids: ["s1"],
      file_paths: ["src/app.py"],
    });
    expect(postSpy).toHaveBeenCalledWith("/agent-tasks/task-99/expand-slices", {
      slice_ids: ["s1"],
      file_paths: ["src/app.py"],
    });
    expect(res.expanded_slice_ids).toEqual(["s1"]);

    const user = userEvent.setup();
    vi.spyOn(agentTasksApi, "expandAgentTaskSlices").mockRejectedValue(
      new Error("Task is already running"),
    );
    const toastError = vi.spyOn(toast, "error").mockImplementation(() => "");

    render(
      <StageHuntingView
        task={task({ id: "task-v11", status: "running" })}
        slices={sampleSlices}
        treeNodes={[]}
        notes={[]}
      />,
    );

    await user.click(screen.getByRole("button", { name: "全选跳过切片" }));
    await user.click(screen.getByRole("button", { name: "追加深挖选中切片 (2)" }));
    await waitFor(() => expect(toastError).toHaveBeenCalledTimes(1));
    expect(toastError).toHaveBeenCalledWith(expect.stringContaining("Task is already running"));
  });
});

describe("ZH/EN i18n parity for v11 routing and slice expansion", () => {
  it("maintains 100% identical non-empty keys in zh/agent.ts and en/agent.ts including all v11 keys", () => {
    const zhKeys = Object.keys(zhAgent).sort();
    const enKeys = Object.keys(enAgent).sort();
    expect(zhKeys).toEqual(enKeys);

    const requiredV11Keys = [
      "roleRoutingCardTitle",
      "roleRoutingDualCriticTitle",
      "roleRoutingMemoryTitle",
      "roleRoutingInheritPrimary",
      "roleRoutingRoleArchitect",
      "roleRoutingRoleHunter",
      "roleRoutingRoleCritic",
      "roleRoutingRoleCriticSecondary",
      "roleRoutingRoleVerifier",
      "roleRoutingRoleCopilot",
      "dualCriticHighSeverityLabel",
      "forceFullReauditLabel",
      "skippedScopeBadge",
      "skippedBudgetBadge",
      "expandSelectedSlices",
      "expandSelectedSlicesCount",
      "expandSlicesSuccess",
    ];
    for (const key of requiredV11Keys) {
      expect(zhKeys).toContain(key);
      expect(enKeys).toContain(key);
    }

    for (const key of zhKeys) {
      expect(typeof zhAgent[key as keyof typeof zhAgent]).toBe("string");
      expect(zhAgent[key as keyof typeof zhAgent].trim().length).toBeGreaterThan(0);
      expect(typeof enAgent[key as keyof typeof enAgent]).toBe("string");
      expect(enAgent[key as keyof typeof enAgent].trim().length).toBeGreaterThan(0);
    }
  });
});
