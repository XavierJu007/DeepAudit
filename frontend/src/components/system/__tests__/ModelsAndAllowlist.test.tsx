import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import { api } from "@/shared/api/database";
import * as ssh from "@/shared/api/sshKeys";
import { SystemConfig } from "../SystemConfig";
import type { UserConfigResponse } from "@/shared/api/llmConfig";

const auth = { isAdmin: true };
vi.mock("@/shared/context/AuthContext", () => ({ useAuth: () => auth }));

const baseConfig: UserConfigResponse = {
  id: "cfg-1",
  user_id: "admin-1",
  created_at: "",
  envProvider: "openai",
  hasEnvApiKey: false,
  allowCustomEndpoints: true,
  allowedEndpoints: [],
  envAllowedEndpoints: [],
  llmConfig: {
    llmProvider: "openai_compatible",
    llmModel: "",
    llmBaseUrl: "http://192.168.1.50:3000/v1",
    llmApiKey: "sk-relay-test",
  },
  otherConfig: { outputLanguage: "en-US" },
};

beforeEach(async () => {
  auth.isAdmin = true;
  await i18n.changeLanguage("en-US");
  vi.spyOn(api, "getUserConfig").mockResolvedValue(baseConfig);
  vi.spyOn(api, "getDefaultConfig").mockResolvedValue(null);
  vi.spyOn(api, "getLLMProviders").mockRejectedValue(new Error("offline"));
  vi.spyOn(api, "fetchLLMModels").mockResolvedValue({
    success: true,
    source: "remote",
    models: Array.from({ length: 10 }, (_, idx) => `relay-model-${idx + 1}`),
    message: "Fetched 10 models",
    endpoint: "http://192.168.1.50:3000/v1/models",
  });
  vi.spyOn(api, "getEndpointAllowlist").mockResolvedValue({
    endpoints: [],
    envEndpoints: ["http://env-relay.local:9000/v1"],
    allowCustomEndpoints: true,
    canManage: true,
  });
  vi.spyOn(api, "updateEndpointAllowlist").mockImplementation(async endpoints => ({
    endpoints,
    envEndpoints: ["http://env-relay.local:9000/v1"],
    allowCustomEndpoints: true,
    canManage: true,
  }));
  vi.spyOn(ssh, "getSSHKey").mockResolvedValue({ has_key: false });
});

afterEach(() => {
  vi.restoreAllMocks();
});

it("fetches remote models, filters lists > 8, and selects a fetched model", async () => {
  const user = userEvent.setup();
  render(<SystemConfig />);
  await screen.findByLabelText("Model name (optional)");

  await user.click(screen.getByRole("button", { name: "Fetch models" }));
  expect(api.fetchLLMModels).toHaveBeenCalledWith({
    provider: "openai_compatible",
    apiKey: "sk-relay-test",
    baseUrl: "http://192.168.1.50:3000/v1",
    customHeaders: "",
  });

  expect(await screen.findByText("Fetched 10 models from remote")).toBeVisible();
  const filterInput = screen.getByLabelText("Filter model names...");
  await user.type(filterInput, "model-10");
  expect(screen.queryByRole("button", { name: "relay-model-2" })).toBeNull();
  await user.click(screen.getByRole("button", { name: "relay-model-10" }));
  expect(screen.getByLabelText("Model name (optional)")).toHaveValue("relay-model-10");
});

it("renders readable FastAPI 422 allowlist error details on fetch failure", async () => {
  vi.mocked(api.fetchLLMModels).mockRejectedValueOnce({
    isAxiosError: true,
    response: {
      status: 422,
      data: {
        detail: [{ msg: "Value error, 模型服务地址未获部署者授权，请检查地址或联系管理员" }],
      },
    },
  });
  const user = userEvent.setup();
  render(<SystemConfig />);
  await screen.findByLabelText("Model name (optional)");
  await user.click(screen.getByRole("button", { name: "Fetch models" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("模型服务地址未获部署者授权");
});

it("lets admins quick-add unallowlisted URLs and manage entries in the allowlist dialog", async () => {
  const user = userEvent.setup();
  render(<SystemConfig />);
  await screen.findByLabelText("API Base URL *");

  const quickAdd = await screen.findByRole("button", { name: "Add to allowlist" });
  await user.click(quickAdd);
  expect(api.updateEndpointAllowlist).toHaveBeenCalledWith(["http://192.168.1.50:3000/v1"]);
  await waitFor(() => expect(screen.queryByRole("button", { name: "Add to allowlist" })).toBeNull());

  await user.click(screen.getByRole("button", { name: /Allowlist/ }));
  const dialog = await screen.findByRole("dialog");
  expect(within(dialog).getByText("http://env-relay.local:9000/v1")).toBeVisible();

  const urlInput = within(dialog).getByPlaceholderText(/your-relay\.com/);
  fireEvent.change(urlInput, { target: { value: "http://10.0.0.8:8000/v1/" } });
  await user.click(within(dialog).getByRole("button", { name: "Add" }));
  expect(api.updateEndpointAllowlist).toHaveBeenLastCalledWith(["http://10.0.0.8:8000/v1"]);
  expect(await within(dialog).findByText("http://10.0.0.8:8000/v1")).toBeVisible();

  await user.click(within(dialog).getByRole("button", { name: "Remove http://10.0.0.8:8000/v1" }));
  expect(api.updateEndpointAllowlist).toHaveBeenLastCalledWith([]);
});

it("hides allowlist mutation controls from non-admin users", async () => {
  auth.isAdmin = false;
  vi.mocked(api.getUserConfig).mockResolvedValue({
    ...baseConfig,
    allowedEndpoints: ["http://192.168.1.88:3000/v1"],
  });
  const user = userEvent.setup();
  render(<SystemConfig />);
  await screen.findByLabelText("API Base URL *");
  expect(screen.queryByRole("button", { name: "Add to allowlist" })).toBeNull();

  await user.click(screen.getByRole("button", { name: /Allowlist/ }));
  const dialog = await screen.findByRole("dialog");
  expect(within(dialog).getByText(/Only system administrators can edit/)).toBeVisible();
  expect(within(dialog).queryByRole("button", { name: "Add" })).toBeNull();
});
