import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import CreateTaskDialog from "@/components/audit/CreateTaskDialog";
import { api as configApi } from "@/shared/api/database";
import * as agentTasksApi from "@/shared/api/agentTasks";
import { apiClient } from "@/shared/api/serverClient";
import * as ssh from "@/shared/api/sshKeys";
import { api as taskFormApi } from "@/shared/config/database";
import type { UserConfigResponse } from "@/shared/api/llmConfig";
import type { Project } from "@/shared/types";
import { SystemConfig } from "../SystemConfig";

vi.mock("@/shared/context/AuthContext", () => ({
  useAuth: () => ({ isAdmin: false, user: { id: "user-1", role: "member" } }),
}));

const baseConfig: UserConfigResponse = {
  id: "cfg-1",
  user_id: "user-1",
  created_at: "",
  envProvider: "openrouter",
  hasEnvApiKey: true,
  llmConfig: {
    llmProvider: "openrouter",
    llmModel: "openrouter/auto",
    llmApiKey: "",
    roleRouting: {
      architect: { model: "", reasoningEffort: "" },
      hunter: { model: "", reasoningEffort: "" },
      critic: { model: "", reasoningEffort: "" },
      verifier: { model: "", reasoningEffort: "" },
    },
    maxCostUsd: null,
    maxRetries: 1,
  },
  otherConfig: { outputLanguage: "en-US" },
  allowCustomEndpoints: false,
};

function makeRepoProject(id = "repo-1"): Project {
  return {
    id,
    name: "Demo Repo",
    source_type: "repository",
    default_branch: "main",
    owner_id: "user-1",
    is_active: true,
    programming_languages: "[]",
    created_at: "",
    updated_at: "",
    repository_url: "https://example.org/demo/repo.git",
  };
}

beforeEach(async () => {
  await i18n.changeLanguage("en");
  HTMLElement.prototype.scrollIntoView ??= () => {};
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("SystemConfig role routing and budget guardrails", () => {
  beforeEach(() => {
    vi.spyOn(configApi, "getUserConfig").mockResolvedValue(baseConfig);
    vi.spyOn(configApi, "getDefaultConfig").mockResolvedValue(null);
    vi.spyOn(configApi, "getLLMProviders").mockRejectedValue(new Error("offline"));
    vi.spyOn(configApi, "updateUserConfig").mockImplementation(async patch => ({
      ...baseConfig,
      llmConfig: { ...baseConfig.llmConfig, ...patch.llmConfig },
      otherConfig: { ...baseConfig.otherConfig, ...patch.otherConfig },
    }));
    vi.spyOn(ssh, "getSSHKey").mockResolvedValue({ has_key: false });
  });

  it("renders all role rows and budget controls, starts clean, becomes dirty, and submits normalized payload", async () => {
    const user = userEvent.setup();
    render(<SystemConfig />);
    await screen.findByText("LLM Configured (Server Env)");

    expect(screen.getByText("Role Model Routing & Budget Guardrails")).toBeVisible();
    for (const role of ["Architect", "Hunter", "Critic", "Verifier"]) {
      expect(screen.getByLabelText(`${role} Model override`)).toHaveValue("");
      expect(screen.getByRole("combobox", { name: `${role} Reasoning effort override` })).toBeVisible();
    }

    const maxCostInput = screen.getByLabelText("Max Cost per Task (USD)");
    const maxRetriesInput = screen.getByLabelText("Max Auto-Retries");
    expect(maxCostInput).toHaveValue(null);
    expect(maxRetriesInput).toHaveValue(1);

    // Clean on initial load: no save controls rendered.
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Save all changes" })).toBeNull();

    // Edit role model override -> becomes dirty.
    fireEvent.change(screen.getByLabelText("Architect Model override"), {
      target: { value: "openai/o3-mini" },
    });
    expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();

    // Edit role reasoning effort override via Radix Select.
    fireEvent.keyDown(screen.getByRole("combobox", { name: "Critic Reasoning effort override" }), {
      key: "ArrowDown",
    });
    fireEvent.click(await screen.findByRole("option", { name: /^High$/ }));

    // Edit maxCostUsd and maxRetries.
    fireEvent.change(maxCostInput, { target: { value: "2.5" } });
    fireEvent.change(maxRetriesInput, { target: { value: "3" } });

    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => {
      expect(configApi.updateUserConfig).toHaveBeenCalledTimes(1);
    });

    expect(configApi.updateUserConfig).toHaveBeenCalledWith({
      llmConfig: expect.objectContaining({
        roleRouting: {
          architect: { model: "openai/o3-mini", reasoningEffort: "" },
          hunter: { model: "", reasoningEffort: "" },
          critic: { model: "", reasoningEffort: "high" },
          verifier: { model: "", reasoningEffort: "" },
        },
        maxCostUsd: 2.5,
        maxRetries: 3,
      }),
    });

    await waitFor(() => {
      expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    });

    // Clearing maxCostUsd sets it back to null and re-enables save.
    fireEvent.change(maxCostInput, { target: { value: "" } });
    expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => {
      expect(configApi.updateUserConfig).toHaveBeenLastCalledWith({
        llmConfig: expect.objectContaining({ maxCostUsd: null }),
      });
    });
  });

  it("blocks saving invalid maxCostUsd or maxRetries values", async () => {
    const user = userEvent.setup();
    render(<SystemConfig />);
    await screen.findByText("LLM Configured (Server Env)");

    const maxCostInput = screen.getByLabelText("Max Cost per Task (USD)");
    const maxRetriesInput = screen.getByLabelText("Max Auto-Retries");

    fireEvent.change(maxCostInput, { target: { value: "-1" } });
    expect(maxCostInput).toHaveAttribute("aria-invalid", "true");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(configApi.updateUserConfig).not.toHaveBeenCalled();

    fireEvent.change(maxCostInput, { target: { value: "5" } });
    fireEvent.change(maxRetriesInput, { target: { value: "6" } });
    expect(maxRetriesInput).toHaveAttribute("aria-invalid", "true");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(configApi.updateUserConfig).not.toHaveBeenCalled();
  });
});

describe("CreateTaskDialog diff_base and maxCostUsd", () => {
  beforeEach(() => {
    vi.spyOn(apiClient, "get").mockResolvedValue({ data: { items: [], total: 0 } });
    vi.spyOn(taskFormApi, "getAllProjects").mockResolvedValue([makeRepoProject()]);
    vi.spyOn(taskFormApi, "getProjectBranches").mockResolvedValue({
      branches: ["main", "develop"],
      default_branch: "main",
    });
  });

  it("forwards diff_base and max_cost_usd in createAgentTask payload for repository projects", async () => {
    const user = userEvent.setup();
    const createSpy = vi.spyOn(agentTasksApi, "createAgentTask").mockResolvedValue({
      id: "agent-task-1",
    } as agentTasksApi.AgentTask);

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <CreateTaskDialog open onOpenChange={vi.fn()} onTaskCreated={vi.fn()} preselectedProjectId="repo-1" />
      </MemoryRouter>,
    );

    const diffBaseInput = await screen.findByLabelText("Diff Base Ref");
    await screen.findByText("main");
    await user.type(diffBaseInput, "origin/main");

    await user.click(screen.getByRole("button", { name: "Advanced options" }));
    const maxCostInput = await screen.findByLabelText("Max Cost (USD)");
    await user.type(maxCostInput, "1.75");

    await user.click(screen.getByRole("button", { name: "Start Agent Audit" }));
    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledTimes(1);
    });
    expect(createSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        project_id: "repo-1",
        branch_name: "main",
        diff_base: "origin/main",
        max_cost_usd: 1.75,
      }),
    );
  });

  it("forwards diff_base in Fast Scan runRepositoryAudit request", async () => {
    const user = userEvent.setup();
    const createAuditSpy = vi.spyOn(taskFormApi, "createAuditTask").mockResolvedValue({
      id: "audit-task-1",
    } as never);

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <CreateTaskDialog open onOpenChange={vi.fn()} onTaskCreated={vi.fn()} preselectedProjectId="repo-1" />
      </MemoryRouter>,
    );

    const diffBaseInput = await screen.findByLabelText("Diff Base Ref");
    await screen.findByText("main");
    await user.type(diffBaseInput, "HEAD~3");

    await user.click(screen.getByText(i18n.t("agent:quickAudit")));
    await user.click(screen.getByRole("button", { name: i18n.t("audit:startQuickScan") }));

    await waitFor(() => {
      expect(createAuditSpy).toHaveBeenCalledTimes(1);
    });
    expect(createAuditSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        project_id: "repo-1",
        branch_name: "main",
        diff_base: "HEAD~3",
      }),
    );
  });
});
