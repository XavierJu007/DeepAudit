import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import enSystem from "@/i18n/locales/en/system";
import zhSystem from "@/i18n/locales/zh/system";
import { MCPConfigPanel } from "../MCPConfigPanel";

const toastSpies = vi.hoisted(() => ({
  success: vi.fn(),
  error: vi.fn(),
}));

vi.mock("sonner", () => ({
  toast: toastSpies,
}));

const EXPECTED_TOOLS = [
  "list_projects",
  "get_project_findings",
  "get_finding_evidence",
  "get_route_matrix",
  "get_task_diff",
  "get_engine_health",
  "submit_finding_review",
  "shadowlens_project_map",
  "shadowlens_trace_call_chain",
  "shadowlens_reachable_sca",
  "shadowlens_variant_sweep",
  "shadowlens_export_report",
  "shadowlens_instant_scan",
  "shadowlens_governance_overview",
  "shadowlens_get_verified_patches",
  "shadowlens_reverse_slice",
  "shadowlens_diff_cone",
  "shadowlens_get_call_graph",
  "shadowlens_compare_tasks",
  "shadowlens_prove_sanitizer_bypass",
];

const EXPECTED_RESOURCES = [
  "shadowlens://engines/status",
  "shadowlens://projects",
  "shadowlens://projects/{project_id}/route-matrix",
  "shadowlens://projects/{project_id}/findings",
];

const REAL_SECRET_PATTERNS = [
  /\bsk-[A-Za-z0-9]{12,}/,
  /\bghp_[A-Za-z0-9]{12,}/,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/,
  /Bearer (?!<YOUR_SHADOWLENS_TOKEN>)[A-Za-z0-9._-]{8,}/,
];

function extractPlaceholders(template: string): string[] {
  const matches = template.match(/\{\{[^}]+\}\}/g) ?? [];
  return [...new Set(matches)].sort();
}

beforeEach(async () => {
  await i18n.changeLanguage("en-US");
  toastSpies.success.mockClear();
  toastSpies.error.mockClear();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("MCPConfigPanel", () => {
  it("renders live endpoint URL, exact 20 tools, exact 4 resources, stdio note, and security boundary notice", () => {
    const expectedEndpoint = `${window.location.origin}/api/v1/mcp`;
    render(<MCPConfigPanel />);

    expect(screen.getByText(expectedEndpoint)).toBeInTheDocument();

    // Exact 20 tools with read/write & permissions
    expect(screen.getByText("Tool catalog (20)")).toBeInTheDocument();
    for (const toolName of EXPECTED_TOOLS) {
      expect(screen.getByText(toolName)).toBeInTheDocument();
    }
    expect(screen.getAllByText("read")).toHaveLength(19);
    expect(screen.getAllByText("write")).toHaveLength(1);
    expect(screen.getByText("TRIAGE + optimistic lock")).toBeInTheDocument();
    expect(screen.getAllByText("Authenticated")).toHaveLength(4);

    // Exact 4 resources
    expect(screen.getByText("Resource catalog (4)")).toBeInTheDocument();
    for (const uri of EXPECTED_RESOURCES) {
      expect(screen.getByText(uri)).toBeInTheDocument();
    }

    // stdio CLI option
    const preBlocks = Array.from(document.querySelectorAll("pre")).map((el) => el.textContent ?? "");
    const stdioBlock = preBlocks.find((text) => text.includes("shadowlens-stdio"));
    expect(stdioBlock).toBeDefined();
    const parsedStdio = JSON.parse(stdioBlock!);
    expect(parsedStdio.mcpServers["shadowlens-stdio"].command).toBe("python");
    expect(parsedStdio.mcpServers["shadowlens-stdio"].args).toEqual(["-m", "app.mcp"]);
    expect(parsedStdio.mcpServers["shadowlens-stdio"].env.SHADOWLENS_API_URL).toBe(expectedEndpoint);
    expect(parsedStdio.mcpServers["shadowlens-stdio"].env.SHADOWLENS_API_TOKEN).toBe("<YOUR_TOKEN>");

    // Security boundary notice
    expect(screen.getByText("Security boundary")).toBeInTheDocument();
    expect(
      screen.getByText(/No shell or command execution, no arbitrary file reads, and no Docker socket access/),
    ).toBeInTheDocument();
  });

  it("switches between Cursor, Claude Desktop, and Antigravity snippets with valid secret-free JSON", async () => {
    const user = userEvent.setup();
    const expectedEndpoint = `${window.location.origin}/api/v1/mcp`;
    render(<MCPConfigPanel />);

    // Default tab: Cursor (mcp.json)
    expect(screen.getByText("mcp.json")).toBeInTheDocument();
    const cursorRaw = screen.getByTestId("mcp-client-snippet").textContent ?? "";
    const cursorJson = JSON.parse(cursorRaw);
    expect(cursorJson.mcpServers.shadowlens.url).toBe(expectedEndpoint);
    expect(cursorJson.mcpServers.shadowlens.headers.Authorization).toBe(
      "Bearer <YOUR_SHADOWLENS_TOKEN>",
    );

    // Claude Desktop (claude_desktop_config.json)
    await user.click(screen.getByRole("tab", { name: "Claude Desktop" }));
    expect(screen.getByText("claude_desktop_config.json")).toBeInTheDocument();
    const claudeRaw = screen.getByTestId("mcp-client-snippet").textContent ?? "";
    const claudeJson = JSON.parse(claudeRaw);
    expect(claudeJson.mcpServers.shadowlens.args).toContain(expectedEndpoint);
    expect(claudeRaw).toContain("<YOUR_SHADOWLENS_TOKEN>");

    // Antigravity (mcp_config.json)
    await user.click(screen.getByRole("tab", { name: "Antigravity" }));
    expect(screen.getByText("mcp_config.json")).toBeInTheDocument();
    const agyRaw = screen.getByTestId("mcp-client-snippet").textContent ?? "";
    const agyJson = JSON.parse(agyRaw);
    expect(agyJson.mcpServers.shadowlens.serverUrl).toBe(expectedEndpoint);
    expect(agyJson.mcpServers.shadowlens.headers.Authorization).toBe(
      "Bearer <YOUR_SHADOWLENS_TOKEN>",
    );

    // Verify no real secrets in any snippet
    for (const raw of [cursorRaw, claudeRaw, agyRaw]) {
      for (const pattern of REAL_SECRET_PATTERNS) {
        expect(raw).not.toMatch(pattern);
      }
    }
  });

  it("copies endpoint URL and active client snippet to clipboard with toast feedback", async () => {
    const user = userEvent.setup();
    const expectedEndpoint = `${window.location.origin}/api/v1/mcp`;
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    render(<MCPConfigPanel />);

    // Copy endpoint URL
    await user.click(screen.getByRole("button", { name: "Copy URL" }));
    expect(writeText).toHaveBeenCalledWith(expectedEndpoint);
    expect(toastSpies.success).toHaveBeenCalledWith("MCP endpoint URL copied");

    // Switch to Antigravity and copy JSON snippet
    await user.click(screen.getByRole("tab", { name: "Antigravity" }));
    const expectedSnippet = screen.getByTestId("mcp-client-snippet").textContent ?? "";
    await user.click(screen.getByRole("button", { name: "Copy JSON" }));
    expect(writeText).toHaveBeenCalledWith(expectedSnippet);
    expect(toastSpies.success).toHaveBeenCalledWith("Copied Antigravity MCP snippet");
  });

  it("maintains EN/ZH key and placeholder parity for mcp* keys", () => {
    const enKeys = Object.keys(enSystem).filter((key) => key.startsWith("mcp")).sort();
    const zhKeys = Object.keys(zhSystem).filter((key) => key.startsWith("mcp")).sort();

    expect(enKeys.length).toBeGreaterThanOrEqual(25);
    expect(zhKeys).toEqual(enKeys);

    for (const key of enKeys) {
      const enValue = enSystem[key as keyof typeof enSystem];
      const zhValue = zhSystem[key as keyof typeof zhSystem];
      expect(extractPlaceholders(zhValue)).toEqual(extractPlaceholders(enValue));
    }
  });
});
