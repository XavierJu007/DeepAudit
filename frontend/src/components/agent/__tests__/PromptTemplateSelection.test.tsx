import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import enAgent from "@/i18n/locales/en/agent";
import zhAgent from "@/i18n/locales/zh/agent";
import CreateAgentTaskDialog from "@/components/agent/CreateAgentTaskDialog";
import CreateTaskDialog from "@/components/audit/CreateTaskDialog";
import * as agentTasksApi from "@/shared/api/agentTasks";
import * as promptsApi from "@/shared/api/prompts";
import type { PromptTemplate } from "@/shared/api/prompts";
import { api } from "@/shared/config/database";
import { apiClient } from "@/shared/api/serverClient";
import type { Project } from "@/shared/types";
import * as zip from "@/shared/utils/zipStorage";

vi.mock("@/shared/context/AuthContext", () => ({ useAuth: () => ({ user: { id: "owner", role: "member" } }) }));

const TEMPLATES: PromptTemplate[] = [
  {
    id: "tpl-default",
    name: "默认代码审计",
    description: "全面的代码审计提示词",
    template_type: "system",
    variables: {},
    is_default: true,
    is_system: true,
    is_active: true,
    sort_order: 0,
    created_at: "",
  },
  {
    id: "tpl-security",
    name: "安全专项审计",
    description: "专注于安全漏洞检测的提示词模板",
    template_type: "system",
    variables: {},
    is_default: false,
    is_system: true,
    is_active: true,
    sort_order: 1,
    created_at: "",
  },
  {
    id: "tpl-perf",
    name: "性能优化审计",
    description: "专注于性能问题检测的提示词模板",
    template_type: "system",
    variables: {},
    is_default: false,
    is_system: true,
    is_active: true,
    sort_order: 2,
    created_at: "",
  },
];

const REPO_PROJECT: Project = {
  id: "proj-1",
  name: "Demo Repo",
  source_type: "repository",
  default_branch: "main",
  owner_id: "owner",
  repository_url: "https://example.test/demo",
  programming_languages: "TypeScript",
  is_active: true,
  created_at: "",
  updated_at: "",
};

beforeEach(async () => {
  await act(() => i18n.changeLanguage("zh"));
  vi.spyOn(promptsApi, "getPromptTemplates").mockResolvedValue({ items: TEMPLATES, total: TEMPLATES.length });
  vi.spyOn(api, "getProjects").mockResolvedValue([REPO_PROJECT]);
  vi.spyOn(api, "getAllProjects").mockResolvedValue([REPO_PROJECT]);
  vi.spyOn(api, "getProjectBranches").mockResolvedValue({ branches: ["main"], default_branch: "main" });
  vi.spyOn(zip, "getZipFileInfo").mockResolvedValue({ has_file: false });
  vi.spyOn(apiClient, "get").mockResolvedValue({ data: { items: [], total: 0 } });
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("preset prompt template selection", () => {
  it("keeps EN and ZH promptTemplate keys in parity", () => {
    const keys = [
      "promptTemplateLabel",
      "promptTemplateBuiltin",
      "promptTemplateBuiltinHint",
      "promptTemplateHint",
    ] as const;
    for (const key of keys) {
      expect(enAgent[key]).toBeTruthy();
      expect(zhAgent[key]).toBeTruthy();
    }
  });

  it("lets CreateAgentTaskDialog pick a non-default preset and sends prompt_template_id", async () => {
    const save = vi.fn().mockResolvedValue({ id: "task-sec" });
    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <CreateAgentTaskDialog open onOpenChange={vi.fn()} createStaticTask={save} initialProjectId="proj-1" />
      </MemoryRouter>
    );
    const user = userEvent.setup();
    const trigger = await screen.findByRole("combobox", { name: "预设提示词模板" });
    await user.click(trigger);
    await user.click(await screen.findByRole("option", { name: /安全专项审计/ }));
    expect(screen.getByText("专注于安全漏洞检测的提示词模板")).toBeVisible();

    await screen.findByText("main");
    await user.click(screen.getByRole("button", { name: "创建并启动审计" }));
    await waitFor(() => expect(save).toHaveBeenCalledTimes(1));
    expect(save.mock.calls[0][0]).toEqual(
      expect.objectContaining({
        project_id: "proj-1",
        prompt_template_id: "tpl-security",
        output_language: "zh-CN",
      })
    );
  });

  it("omits prompt_template_id when built-in engine prompt only is selected", async () => {
    const save = vi.fn().mockResolvedValue({ id: "task-builtin" });
    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <CreateAgentTaskDialog open onOpenChange={vi.fn()} createStaticTask={save} initialProjectId="proj-1" />
      </MemoryRouter>
    );
    const user = userEvent.setup();
    const trigger = await screen.findByRole("combobox", { name: "预设提示词模板" });
    await user.click(trigger);
    await user.click(await screen.findByRole("option", { name: "仅使用引擎内置提示词" }));

    await screen.findByText("main");
    await user.click(screen.getByRole("button", { name: "创建并启动审计" }));
    await waitFor(() => expect(save).toHaveBeenCalledTimes(1));
    expect(save.mock.calls[0][0]).not.toHaveProperty("prompt_template_id");
  });

  it("forwards selected preset prompt template from CreateTaskDialog in Agent Audit mode", async () => {
    const createSpy = vi.spyOn(agentTasksApi, "createAgentTask").mockResolvedValue({
      id: "agent-task-tpl",
    } as agentTasksApi.AgentTask);
    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <CreateTaskDialog open onOpenChange={vi.fn()} onTaskCreated={vi.fn()} preselectedProjectId="proj-1" />
      </MemoryRouter>
    );
    const user = userEvent.setup();
    const trigger = await screen.findByRole("combobox", { name: "预设提示词模板" });
    await user.click(trigger);
    await user.click(await screen.findByRole("option", { name: /性能优化审计/ }));

    await screen.findByText("main");
    await user.click(screen.getByRole("button", { name: "启动 Agent 审计" }));
    await waitFor(() => expect(createSpy).toHaveBeenCalledTimes(1));
    expect(createSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        project_id: "proj-1",
        prompt_template_id: "tpl-perf",
        output_language: "zh-CN",
      })
    );
  });
});
