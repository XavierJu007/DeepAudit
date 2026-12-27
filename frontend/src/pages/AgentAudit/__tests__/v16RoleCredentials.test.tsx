import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import * as agentTasksApi from "@/shared/api/agentTasks";
import { api } from "@/shared/config/database";
import { apiClient } from "@/shared/api/serverClient";
import CreateAgentTaskDialog from "@/components/agent/CreateAgentTaskDialog";
import { VerificationPacketCard } from "../components/VerificationPacketCard";
import { finding } from "./fixtures";

const authState = {
  isAdmin: false,
  user: { id: "user-1", role: "member" },
};

vi.mock("@/shared/context/AuthContext", () => ({
  useAuth: () => authState,
}));

const toastSpies = vi.hoisted(() => ({
  success: vi.fn(),
  error: vi.fn(),
  info: vi.fn(),
}));

vi.mock("sonner", () => ({
  toast: toastSpies,
}));

function setupCreateDialogMocks() {
  vi.spyOn(apiClient, "get").mockResolvedValue({ data: { items: [], total: 0 } });
  vi.spyOn(api, "getAllProjects").mockResolvedValue([
    {
      id: "proj-v16",
      name: "AuthPortal",
      source_type: "repository",
      default_branch: "main",
      owner_id: "user-1",
      repository_url: "https://example.test/auth-portal.git",
      programming_languages: "TypeScript",
      is_active: true,
      created_at: "",
      updated_at: "",
      current_user_role: "member",
    },
  ]);
  vi.spyOn(api, "getProjectBranches").mockResolvedValue({
    branches: ["main"],
    default_branch: "main",
  });
}

beforeEach(async () => {
  await act(() => i18n.changeLanguage("en"));
  window.localStorage.clear();
  window.sessionStorage.clear();
  authState.isAdmin = false;
  authState.user = { id: "user-1", role: "member" };
  toastSpies.success.mockClear();
  toastSpies.error.mockClear();
  toastSpies.info.mockClear();
});

afterEach(async () => {
  cleanup();
  vi.restoreAllMocks();
  window.localStorage.clear();
  window.sessionStorage.clear();
  await act(() => i18n.changeLanguage("zh"));
});

describe("CreateAgentTaskDialog — v16 role_credentials", () => {
  it("keeps role credentials collapsed by default and omits role_credentials when blank", async () => {
    setupCreateDialogMocks();
    const user = userEvent.setup();
    const save = vi.fn().mockResolvedValue({ id: "task-v16-blank" });

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <CreateAgentTaskDialog
          open
          onOpenChange={vi.fn()}
          createStaticTask={save}
          initialProjectId="proj-v16"
        />
      </MemoryRouter>,
    );

    await screen.findByText("main");
    const liveSection = document.querySelector("[data-live-verification-section]") as HTMLDetailsElement;
    await user.click(within(liveSection).getByText("Live blind verification"));
    await user.click(within(liveSection).getByRole("combobox", { name: "Verification mode" }));
    await user.click(await screen.findByRole("option", { name: "Managed Stack (Isolated Docker)" }));

    const roleSection = liveSection.querySelector("[data-role-credentials-section]") as HTMLDetailsElement;
    expect(roleSection).not.toBeNull();
    expect(roleSection.open).toBe(false);

    await user.click(screen.getByRole("button", { name: "Create and start audit" }));
    await waitFor(() => expect(save).toHaveBeenCalledTimes(1));
    expect(save.mock.calls[0][0].live_verification).toEqual({
      mode: "managed_stack",
      trigger_severities: ["critical", "high"],
      allow_dependency_cache: false,
    });
    expect(save.mock.calls[0][0].live_verification).not.toHaveProperty("role_credentials");
  });

  it("submits admin + user_a on managed_stack, omits blank user_b, clears state, and never writes web storage", async () => {
    setupCreateDialogMocks();
    const user = userEvent.setup();
    const save = vi.fn().mockResolvedValue({ id: "task-v16-managed" });
    const onOpenChange = vi.fn();

    const { rerender } = render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <CreateAgentTaskDialog
          open
          onOpenChange={onOpenChange}
          createStaticTask={save}
          initialProjectId="proj-v16"
        />
      </MemoryRouter>,
    );

    await screen.findByText("main");
    const liveSection = document.querySelector("[data-live-verification-section]") as HTMLDetailsElement;
    await user.click(within(liveSection).getByText("Live blind verification"));
    await user.click(within(liveSection).getByRole("combobox", { name: "Verification mode" }));
    await user.click(await screen.findByRole("option", { name: "Managed Stack (Isolated Docker)" }));

    const roleSection = liveSection.querySelector("[data-role-credentials-section]") as HTMLDetailsElement;
    await user.click(within(roleSection).getByText("Test role credentials (optional)"));
    expect(roleSection.open).toBe(true);

    const adminPass = within(roleSection).getByLabelText("admin password");
    const userAPass = within(roleSection).getByLabelText("user_a password");
    expect(adminPass).toHaveAttribute("type", "password");
    expect(adminPass).toHaveAttribute("autocomplete", "off");
    expect(userAPass).toHaveAttribute("type", "password");
    expect(userAPass).toHaveAttribute("autocomplete", "off");

    await user.type(within(roleSection).getByLabelText("admin username"), "admin_user");
    await user.type(adminPass, "Admin!Pass#1");
    await user.type(within(roleSection).getByLabelText("user_a username"), "alice");
    await user.type(userAPass, "Alice!Pass#2");

    await user.click(screen.getByRole("button", { name: "Create and start audit" }));
    await waitFor(() => expect(save).toHaveBeenCalledTimes(1));

    const payload = save.mock.calls[0][0];
    expect(payload.live_verification).toEqual({
      mode: "managed_stack",
      trigger_severities: ["critical", "high"],
      allow_dependency_cache: false,
      role_credentials: {
        admin: { username: "admin_user", password: "Admin!Pass#1" },
        user_a: { username: "alice", password: "Alice!Pass#2" },
      },
    });
    expect(payload.live_verification.role_credentials).not.toHaveProperty("user_b");
    expect(adminPass).toHaveValue("");
    expect(userAPass).toHaveValue("");
    const dump = JSON.stringify({ ...window.localStorage, ...window.sessionStorage });
    expect(dump).not.toContain("Admin!Pass#1");
    expect(dump).not.toContain("Alice!Pass#2");
    expect(dump).not.toContain("admin_user");
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);

    // Reopen dialog confirms state stays cleared
    rerender(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <CreateAgentTaskDialog
          open={false}
          onOpenChange={onOpenChange}
          createStaticTask={save}
          initialProjectId="proj-v16"
        />
      </MemoryRouter>,
    );
    rerender(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <CreateAgentTaskDialog
          open
          onOpenChange={onOpenChange}
          createStaticTask={save}
          initialProjectId="proj-v16"
        />
      </MemoryRouter>,
    );
    await screen.findByText("main");
    const liveReopened = document.querySelector("[data-live-verification-section]") as HTMLDetailsElement;
    await user.click(within(liveReopened).getByText("Live blind verification"));
    await user.click(within(liveReopened).getByRole("combobox", { name: "Verification mode" }));
    await user.click(await screen.findByRole("option", { name: "Managed Stack (Isolated Docker)" }));
    const roleReopened = liveReopened.querySelector("[data-role-credentials-section]") as HTMLDetailsElement;
    await user.click(within(roleReopened).getByText("Test role credentials (optional)"));
    expect(within(roleReopened).getByLabelText("admin username")).toHaveValue("");
    expect(within(roleReopened).getByLabelText("admin password")).toHaveValue("");
  });

  it("submits role_credentials on external_staging and blocks incomplete role entries", async () => {
    setupCreateDialogMocks();
    const user = userEvent.setup();
    const save = vi.fn().mockResolvedValue({ id: "task-v16-staging" });

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <CreateAgentTaskDialog
          open
          onOpenChange={vi.fn()}
          createStaticTask={save}
          initialProjectId="proj-v16"
        />
      </MemoryRouter>,
    );

    await screen.findByText("main");
    const liveSection = document.querySelector("[data-live-verification-section]") as HTMLDetailsElement;
    await user.click(within(liveSection).getByText("Live blind verification"));
    await user.click(within(liveSection).getByRole("combobox", { name: "Verification mode" }));
    await user.click(await screen.findByRole("option", { name: "External Staging URL" }));
    await user.type(within(liveSection).getByLabelText("Staging base URL"), "https://staging.portal.test");

    const roleSection = liveSection.querySelector("[data-role-credentials-section]") as HTMLDetailsElement;
    await user.click(within(roleSection).getByText("Test role credentials (optional)"));
    await user.type(within(roleSection).getByLabelText("admin username"), "admin_only");

    await user.click(screen.getByRole("button", { name: "Create and start audit" }));
    expect(save).not.toHaveBeenCalled();
    expect(within(roleSection).getByRole("alert")).toHaveTextContent(
      "Enter both username and password for admin, or leave both blank.",
    );

    await user.type(within(roleSection).getByLabelText("admin password"), "SecretStaging!9");
    await user.click(screen.getByRole("button", { name: "Create and start audit" }));
    await waitFor(() => expect(save).toHaveBeenCalledTimes(1));

    expect(save.mock.calls[0][0].live_verification).toEqual({
      mode: "external_staging",
      staging_url: "https://staging.portal.test",
      allow_private_staging: false,
      trigger_severities: ["critical", "high"],
      role_credentials: {
        admin: { username: "admin_only", password: "SecretStaging!9" },
      },
    });
  });

  it("clears role_credentials and error when switching liveMode or project", async () => {
    setupCreateDialogMocks();
    vi.spyOn(api, "getAllProjects").mockResolvedValue([
      {
        id: "proj-v16",
        name: "AuthPortal",
        source_type: "repository",
        default_branch: "main",
        owner_id: "user-1",
        repository_url: "https://example.test/auth-portal.git",
        programming_languages: "TypeScript",
        is_active: true,
        created_at: "",
        updated_at: "",
        current_user_role: "member",
      },
      {
        id: "proj-v16-other",
        name: "BillingAPI",
        source_type: "repository",
        default_branch: "develop",
        owner_id: "user-1",
        repository_url: "https://example.test/billing-api.git",
        programming_languages: "Python",
        is_active: true,
        created_at: "",
        updated_at: "",
        current_user_role: "member",
      },
    ]);
    vi.spyOn(api, "getProjectBranches").mockImplementation(async projectId =>
      projectId === "proj-v16-other"
        ? { branches: ["develop"], default_branch: "develop" }
        : { branches: ["main"], default_branch: "main" },
    );

    const user = userEvent.setup();
    const save = vi.fn().mockResolvedValue({ id: "task-v16-switched" });

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <CreateAgentTaskDialog
          open
          onOpenChange={vi.fn()}
          createStaticTask={save}
          initialProjectId="proj-v16"
        />
      </MemoryRouter>,
    );

    await screen.findByText("main");
    const liveSection = document.querySelector("[data-live-verification-section]") as HTMLDetailsElement;
    await user.click(within(liveSection).getByText("Live blind verification"));
    await user.click(within(liveSection).getByRole("combobox", { name: "Verification mode" }));
    await user.click(await screen.findByRole("option", { name: "Managed Stack (Isolated Docker)" }));

    let roleSection = liveSection.querySelector("[data-role-credentials-section]") as HTMLDetailsElement;
    await user.click(within(roleSection).getByText("Test role credentials (optional)"));
    await user.type(within(roleSection).getByLabelText("admin username"), "portal_admin");
    await user.type(within(roleSection).getByLabelText("user_a username"), "alice");
    await user.type(within(roleSection).getByLabelText("user_a password"), "Alice!Pass#1");

    await user.click(screen.getByRole("button", { name: "Create and start audit" }));
    expect(within(roleSection).getByRole("alert")).toBeVisible();

    // Switching managed_stack -> external_staging clears typed credentials and error immediately
    await user.click(within(liveSection).getByRole("combobox", { name: "Verification mode" }));
    await user.click(await screen.findByRole("option", { name: "External Staging URL" }));
    roleSection = liveSection.querySelector("[data-role-credentials-section]") as HTMLDetailsElement;
    expect(within(roleSection).getByLabelText("admin username")).toHaveValue("");
    expect(within(roleSection).getByLabelText("user_a username")).toHaveValue("");
    expect(within(roleSection).getByLabelText("user_a password")).toHaveValue("");
    expect(within(roleSection).queryByRole("alert")).toBeNull();

    // Switching external_staging -> disabled -> managed_stack also clears credentials
    await user.type(within(roleSection).getByLabelText("admin username"), "staging_admin");
    await user.type(within(roleSection).getByLabelText("admin password"), "Staging!Pass#2");
    await user.click(within(liveSection).getByRole("combobox", { name: "Verification mode" }));
    await user.click(await screen.findByRole("option", { name: "Disabled" }));
    await user.click(within(liveSection).getByRole("combobox", { name: "Verification mode" }));
    await user.click(await screen.findByRole("option", { name: "Managed Stack (Isolated Docker)" }));
    roleSection = liveSection.querySelector("[data-role-credentials-section]") as HTMLDetailsElement;
    await user.click(within(roleSection).getByText("Test role credentials (optional)"));
    expect(within(roleSection).getByLabelText("admin username")).toHaveValue("");
    expect(within(roleSection).getByLabelText("admin password")).toHaveValue("");

    // Switching project clears typed credentials and error immediately and never submits them
    await user.type(within(roleSection).getByLabelText("admin username"), "proj1_admin");
    await user.type(within(roleSection).getByLabelText("user_a username"), "proj1_alice");
    await user.type(within(roleSection).getByLabelText("user_a password"), "Proj1!Secret#3");
    await user.click(screen.getByRole("button", { name: "Create and start audit" }));
    expect(within(roleSection).getByRole("alert")).toBeVisible();

    await user.click(screen.getByRole("combobox", { name: "Project" }));
    await user.click(await screen.findByRole("option", { name: "BillingAPI" }));
    await screen.findByText("develop");
    expect(within(roleSection).getByLabelText("admin username")).toHaveValue("");
    expect(within(roleSection).getByLabelText("user_a username")).toHaveValue("");
    expect(within(roleSection).getByLabelText("user_a password")).toHaveValue("");
    expect(within(roleSection).queryByRole("alert")).toBeNull();

    await user.click(screen.getByRole("button", { name: "Create and start audit" }));
    await waitFor(() => expect(save).toHaveBeenCalledTimes(1));
    expect(save.mock.calls[0][0].project_id).toBe("proj-v16-other");
    expect(save.mock.calls[0][0].live_verification).toEqual({
      mode: "managed_stack",
      trigger_severities: ["critical", "high"],
      allow_dependency_cache: false,
    });
    expect(save.mock.calls[0][0].live_verification).not.toHaveProperty("role_credentials");
  });
});

describe("VerificationPacketCard — v16 role_credentials & configured_roles", () => {
  it("renders configured_roles read-only label with zero secret values", () => {
    const packetFinding = finding({
      id: "f-v16-configured",
      task_id: "task-v16",
      verification_tier: "tier_a_live_verified",
      verification_status: "live_confirmed",
      blind_repro: {
        verdict: "live_reproduced",
        mode: "managed_stack",
        evidence_summary: "Confirmed horizontal access bypass.",
        configured_roles: ["admin", "user_a"],
        has_role_credentials: true,
        role_credentials: { admin: { username: "root", password: "LEAK_SHOULD_NOT_APPEAR" } },
      },
    });

    const { container } = render(
      <VerificationPacketCard finding={packetFinding} taskId="task-v16" />,
    );

    expect(container.querySelector("[data-configured-roles]")).toHaveTextContent(
      "Configured roles: admin, user_a",
    );
    expect(container.textContent).not.toContain("LEAK_SHOULD_NOT_APPEAR");
  });

  it("renders hidden label when has_role_credentials is true without role names", () => {
    const packetFinding = finding({
      id: "f-v16-hidden",
      task_id: "task-v16",
    });

    render(
      <VerificationPacketCard
        finding={packetFinding}
        taskId="task-v16"
        hasRoleCredentials
      />,
    );

    expect(document.querySelector("[data-configured-roles]")).toHaveTextContent(
      "Configured roles: set (hidden)",
    );
  });

  it("submits role_credentials in BlindReproduceDialog and clears state on submit and close", async () => {
    const user = userEvent.setup();
    const baseFinding = finding({
      id: "f-v16-repro",
      task_id: "task-v16",
      verification_tier: "tier_b_script",
      framework_caveat: true,
      poc_code: "python3 check.py",
    });

    const reproSpy = vi.spyOn(agentTasksApi, "blindReproduceAgentFinding").mockResolvedValue({
      task_id: "task-v16",
      finding_id: "f-v16-repro",
      verdict: "live_reproduced",
      verification_tier: "tier_a_live_verified",
      status: "verified",
      is_verified: true,
      framework_caveat: false,
      blind_repro: {
        verdict: "live_reproduced",
        mode: "managed_stack",
        configured_roles: ["admin", "user_a"],
        has_role_credentials: true,
      },
      finding: finding({
        ...baseFinding,
        verification_tier: "tier_a_live_verified",
        verification_status: "live_confirmed",
        blind_repro: {
          verdict: "live_reproduced",
          mode: "managed_stack",
          configured_roles: ["admin", "user_a"],
          has_role_credentials: true,
        },
      }),
    });

    render(
      <VerificationPacketCard
        finding={baseFinding}
        taskId="task-v16"
        configuredRoles={["admin", "user_a"]}
        hasRoleCredentials
      />,
    );

    await user.click(screen.getByRole("button", { name: "Blind Reproduce" }));
    const dialog = await screen.findByRole("dialog");
    const roleSection = dialog.querySelector("[data-role-credentials-section]") as HTMLDetailsElement;
    expect(roleSection).not.toBeNull();
    expect(roleSection.open).toBe(false);

    await user.click(within(roleSection).getByText("Test role credentials (optional)"));
    expect(within(roleSection).getByText("Configured roles: admin, user_a")).toBeVisible();

    const adminPass = within(roleSection).getByLabelText("admin password");
    const userAPass = within(roleSection).getByLabelText("user_a password");
    expect(adminPass).toHaveAttribute("type", "password");
    expect(adminPass).toHaveAttribute("autocomplete", "off");

    await user.type(within(roleSection).getByLabelText("admin username"), "ops_admin");
    await user.type(adminPass, "OpsSecret#1");
    await user.type(within(roleSection).getByLabelText("user_a username"), "bob");
    await user.type(userAPass, "BobSecret#2");

    await user.click(within(dialog).getByRole("button", { name: "Run Blind Reproduce" }));
    await waitFor(() => expect(reproSpy).toHaveBeenCalledTimes(1));

    expect(reproSpy).toHaveBeenCalledWith("task-v16", "f-v16-repro", {
      mode: "managed_stack",
      allow_dependency_cache: false,
      enable_enrichment_retry: true,
      role_credentials: {
        admin: { username: "ops_admin", password: "OpsSecret#1" },
        user_a: { username: "bob", password: "BobSecret#2" },
      },
    });
    expect(adminPass).toHaveValue("");
    expect(userAPass).toHaveValue("");
    const dump = JSON.stringify({ ...window.localStorage, ...window.sessionStorage });
    expect(dump).not.toContain("OpsSecret#1");
    expect(dump).not.toContain("BobSecret#2");
    expect(dump).not.toContain("ops_admin");
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);

    // Close and reopen verifies credentials remain cleared
    await user.keyboard("{Escape}");
    await user.click(screen.getByRole("button", { name: "Blind Reproduce" }));
    const reopened = await screen.findByRole("dialog");
    const reopenedRoleSection = reopened.querySelector("[data-role-credentials-section]") as HTMLDetailsElement;
    expect(reopenedRoleSection.open).toBe(false);
    await user.click(within(reopenedRoleSection).getByText("Test role credentials (optional)"));
    expect(within(reopenedRoleSection).getByLabelText("admin username")).toHaveValue("");
    expect(within(reopenedRoleSection).getByLabelText("admin password")).toHaveValue("");
  });
});
