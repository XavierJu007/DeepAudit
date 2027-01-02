import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import enSystem from "@/i18n/locales/en/system";
import zhSystem from "@/i18n/locales/zh/system";
import {
  nornelleIntegrationApi,
  type NornelleIntegrationStatus,
  type NornelleSelfCheckResult,
} from "@/shared/api/nornelleIntegration";
import { NornelleIntegrationPanel } from "../NornelleIntegrationPanel";

const toastSpies = vi.hoisted(() => ({
  success: vi.fn(),
  error: vi.fn(),
}));

const authState = vi.hoisted(() => ({ isAdmin: true }));

vi.mock("sonner", () => ({
  toast: toastSpies,
}));

vi.mock("@/shared/context/AuthContext", () => ({
  useAuth: () => authState,
}));

function makeStatus(overrides: Partial<NornelleIntegrationStatus> = {}): NornelleIntegrationStatus {
  return {
    protocol_version: "v7.0",
    endpoints: {
      stream_ndjson: "/api/v1/stream",
      stream_grpc: "/shadowlens.v1.StreamService/LiveStream",
      mcp_http: "/api/v1/mcp",
      reverse_slice: "/api/v1/projects/{project_id}/reverse-slice",
      diff_cone: "/api/v1/projects/{project_id}/diff-cone",
      call_graph: "/api/v1/projects/{project_id}/call-graph",
    },
    capabilities: ["heartbeat", "reverse_slice", "diff_cone", "events"],
    stream: {
      active_connections: 1,
      sessions: [
        {
          session_id: "sess-abc123",
          user_id: "user-001",
          transport: "ndjson",
          connected_at: "2026-12-31T08:00:00Z",
          frames_in: 14,
          frames_out: 16,
          heartbeats_in: 5,
          heartbeats_out: 5,
        },
      ],
      frames_in: 14,
      frames_out: 16,
      heartbeats_in: 5,
      heartbeats_out: 5,
      reverse_slice_count: 9,
      reverse_slice_avg_ms: 12.4,
      reverse_slice_cache_hits: 6,
      diff_cone_count: 3,
      verifypack_writebacks: 2,
      recent_events: [
        {
          event_type: "finding_feedback",
          project_id: "proj-42",
          timestamp: "2026-12-31T08:05:00Z",
          summary: "confirmed via verifypack vp-7",
        },
      ],
    },
    cache: {
      entries: 4,
      max_entries: 16,
      ttl_seconds: 900,
      hits: 12,
      misses: 3,
      hit_rate: 0.8,
      evictions: 1,
    },
    ...overrides,
  };
}

function makeSelfCheck(overrides: Partial<NornelleSelfCheckResult> = {}): NornelleSelfCheckResult {
  return {
    ok: true,
    checked_at: "2026-12-31T08:10:00Z",
    checks: [
      { name: "stream_hub", status: "pass", detail: "NDJSON & gRPC ASGI handlers ready" },
      { name: "mcp_tools", status: "warn", detail: "18 tools loaded; optional pack disabled" },
      { name: "whitebox_cache", status: "fail", detail: "Simulated probe failure" },
    ],
    ...overrides,
  };
}

function extractPlaceholders(template: string): string[] {
  const matches = template.match(/\{\{[^}]+\}\}/g) ?? [];
  return [...new Set(matches)].sort();
}

beforeEach(async () => {
  await i18n.changeLanguage("en-US");
  authState.isAdmin = true;
  toastSpies.success.mockClear();
  toastSpies.error.mockClear();
  vi.spyOn(nornelleIntegrationApi, "getStatus").mockResolvedValue(makeStatus());
  vi.spyOn(nornelleIntegrationApi, "runSelfCheck").mockResolvedValue(makeSelfCheck());
  vi.spyOn(nornelleIntegrationApi, "clearCache").mockResolvedValue({
    cleared: 4,
    cache: {
      entries: 0,
      max_entries: 16,
      ttl_seconds: 900,
      hits: 12,
      misses: 3,
      hit_rate: 0.8,
      evictions: 1,
    },
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("NornelleIntegrationPanel", () => {
  it("renders resolved endpoints, live telemetry strip, sessions, and recent events", async () => {
    const origin = window.location.origin;
    render(<NornelleIntegrationPanel />);

    expect(await screen.findByText(`${origin}/api/v1/stream`)).toBeInTheDocument();
    expect(
      screen.getByText(`${origin}/shadowlens.v1.StreamService/LiveStream`),
    ).toBeInTheDocument();
    expect(screen.getByText(`${origin}/api/v1/mcp`)).toBeInTheDocument();
    expect(screen.getByText("v7.0")).toBeInTheDocument();

    expect(screen.getByTestId("nornelle-active-streams")).toHaveTextContent("1");
    expect(screen.getByTestId("nornelle-reverse-slice")).toHaveTextContent("9");
    expect(screen.getByText("12.4 ms")).toBeInTheDocument();
    expect(screen.getByTestId("nornelle-cache-hit-rate")).toHaveTextContent("80.0%");
    expect(screen.getByTestId("nornelle-cache-hits-total")).toHaveTextContent("12/15");
    expect(screen.getByTestId("nornelle-diff-cone")).toHaveTextContent("3");
    expect(screen.getByTestId("nornelle-writebacks")).toHaveTextContent("2");

    expect(screen.getByText("sess-abc123")).toBeInTheDocument();
    expect(screen.getByText("user-001")).toBeInTheDocument();
    expect(screen.getByText("ndjson")).toBeInTheDocument();
    expect(screen.getByText("finding_feedback")).toBeInTheDocument();
    expect(screen.getByText("proj-42")).toBeInTheDocument();
    expect(screen.getByText("confirmed via verifypack vp-7")).toBeInTheDocument();
  });

  it("renders graceful empty states for sessions and recent events", async () => {
    vi.mocked(nornelleIntegrationApi.getStatus).mockResolvedValue(
      makeStatus({
        stream: {
          ...makeStatus().stream,
          active_connections: 0,
          sessions: [],
          recent_events: [],
        },
      }),
    );

    render(<NornelleIntegrationPanel />);

    expect(await screen.findByText("No active stream sessions.")).toBeInTheDocument();
    expect(screen.getByText("No recent integration events.")).toBeInTheDocument();
  });

  it("shows an inline alert on status load failure and recovers on retry", async () => {
    const user = userEvent.setup();
    vi.mocked(nornelleIntegrationApi.getStatus)
      .mockRejectedValueOnce(new Error("network offline"))
      .mockResolvedValueOnce(makeStatus());

    render(<NornelleIntegrationPanel />);

    expect(await screen.findByRole("alert")).toHaveTextContent("network offline");
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("sess-abc123")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("copies endpoint URL to clipboard with toast feedback", async () => {
    const user = userEvent.setup();
    const origin = window.location.origin;
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    render(<NornelleIntegrationPanel />);
    await screen.findByText(`${origin}/api/v1/stream`);

    await user.click(screen.getByRole("button", { name: "Copy gRPC-JSON HTTP/2 URL" }));
    expect(writeText).toHaveBeenCalledWith(`${origin}/shadowlens.v1.StreamService/LiveStream`);
    expect(toastSpies.success).toHaveBeenCalledWith("Copied gRPC-JSON HTTP/2 URL");
  });

  it("triggers self-check and displays pass, warn, and fail subsystem diagnostics", async () => {
    const user = userEvent.setup();
    render(<NornelleIntegrationPanel />);
    await screen.findByText("sess-abc123");

    expect(screen.queryByTestId("nornelle-self-check-section")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Self-Check" }));

    expect(nornelleIntegrationApi.runSelfCheck).toHaveBeenCalledTimes(1);
    const section = await screen.findByTestId("nornelle-self-check-section");
    expect(section).toBeInTheDocument();
    expect(screen.getByText("stream_hub")).toBeInTheDocument();
    expect(screen.getByText("mcp_tools")).toBeInTheDocument();
    expect(screen.getByText("whitebox_cache")).toBeInTheDocument();
    expect(screen.getByText("WARN")).toBeInTheDocument();
    expect(screen.getByText("FAIL")).toBeInTheDocument();
    expect(toastSpies.success).toHaveBeenCalledWith("Nornelle integration self-check passed");
  });

  it("clears whitebox cache, toasts cleared count, and refreshes status for admins", async () => {
    const user = userEvent.setup();
    render(<NornelleIntegrationPanel />);
    await screen.findByTestId("nornelle-cache-hits-total");

    await user.click(screen.getByRole("button", { name: "Clear Cache" }));

    await waitFor(() => {
      expect(nornelleIntegrationApi.clearCache).toHaveBeenCalledTimes(1);
      expect(nornelleIntegrationApi.clearCache).toHaveBeenCalledWith();
    });
    expect(toastSpies.success).toHaveBeenCalledWith("Cleared 4 whitebox cache entries");
    expect(nornelleIntegrationApi.getStatus).toHaveBeenCalledTimes(2);
  });

  it("hides global Clear Cache button for non-admin users", async () => {
    authState.isAdmin = false;
    render(<NornelleIntegrationPanel />);
    await screen.findByTestId("nornelle-cache-hits-total");
    expect(screen.queryByRole("button", { name: "Clear Cache" })).toBeNull();
  });

  it("maintains EN/ZH key and placeholder parity for nornelle* keys", () => {
    const enKeys = Object.keys(enSystem)
      .filter((key) => key.startsWith("nornelle"))
      .sort();
    const zhKeys = Object.keys(zhSystem)
      .filter((key) => key.startsWith("nornelle"))
      .sort();

    expect(enKeys.length).toBeGreaterThanOrEqual(40);
    expect(zhKeys).toEqual(enKeys);

    for (const key of enKeys) {
      const enValue = enSystem[key as keyof typeof enSystem];
      const zhValue = zhSystem[key as keyof typeof zhSystem];
      expect(extractPlaceholders(zhValue)).toEqual(extractPlaceholders(enValue));
    }
  });
});
