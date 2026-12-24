import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import enSystem from "@/i18n/locales/en/system";
import zhSystem from "@/i18n/locales/zh/system";
import { systemHealthApi, type RuntimeHealthReport } from "@/shared/api/systemHealth";
import { EngineDoctorPanel } from "../EngineDoctorPanel";

const auth = {
  isAdmin: false,
  user: { id: "user-1", role: "member" },
};

vi.mock("@/shared/context/AuthContext", () => ({
  useAuth: () => auth,
}));

const toastSpies = vi.hoisted(() => ({
  success: vi.fn(),
  error: vi.fn(),
}));

vi.mock("sonner", () => ({
  toast: toastSpies,
}));

function makeReport(overrides: Partial<RuntimeHealthReport> = {}): RuntimeHealthReport {
  return {
    checked_at: "2026-12-24T02:00:00Z",
    overall_status: "DEGRADED",
    docker: {
      available: true,
      status: "READY",
      server_version: "27.1.1",
      os_type: "linux",
      architecture: "arm64",
      mem_total_bytes: 8 * 1024 * 1024 * 1024,
      cpus: 4,
      error: null,
    },
    sandbox_profiles: [
      {
        profile: "base",
        image: "shadowlens/sandbox-base:latest",
        published_image: "ghcr.io/example/shadowlens-base:latest",
        status: "READY",
        local_tag_present: true,
        published_tag_present: false,
        size_bytes: 512 * 1024 * 1024,
        build_command: "docker build -t shadowlens/sandbox-base:latest docker/sandbox/base",
        features: "Python, Node.js, semgrep",
      },
      {
        profile: "deep",
        image: "shadowlens/sandbox-deep:latest",
        published_image: null,
        status: "NOT_BUILT",
        local_tag_present: false,
        published_tag_present: false,
        size_bytes: null,
        build_command: "docker build -t shadowlens/sandbox-deep:latest docker/sandbox/deep",
        features: "CodeQL, Joern, full JVM",
      },
    ],
    cli_tools: [
      { name: "semgrep", status: "READY", version: "1.90.0", source: "host" },
      { name: "codeql", status: "MISSING", version: null, source: "missing" },
    ],
    extension_pack: {
      loaded: true,
      enabled: true,
      pack_id: "acme-pack",
      version: "1.2.0",
      compatible: false,
      core_version: ">=2.0.0",
      prompt_count: 4,
      rule_count: 12,
      warnings: ["Pack targets core >=2.0.0"],
    },
    analysis_cache: {
      root_configured: true,
      total_entries: 5,
      ready_entries: 4,
      corrupt_entries: 1,
      total_bytes: 128 * 1024 * 1024,
      ttl_days: 30,
      by_engine: {
        codeql: { entries: 3, bytes: 96 * 1024 * 1024 },
        joern: { entries: 2, bytes: 32 * 1024 * 1024 },
      },
    },
    recommendations: ["Build the deep sandbox profile to enable CodeQL and Joern."],
    ...overrides,
  };
}

function extractPlaceholders(template: string): string[] {
  const matches = template.match(/\{\{[^}]+\}\}/g) ?? [];
  return [...new Set(matches)].sort();
}

beforeEach(async () => {
  await i18n.changeLanguage("en-US");
  auth.isAdmin = false;
  auth.user = { id: "user-1", role: "member" };
  toastSpies.success.mockClear();
  toastSpies.error.mockClear();
  vi.spyOn(systemHealthApi, "getRuntimeHealth").mockResolvedValue(makeReport());
  vi.spyOn(systemHealthApi, "exportRuntimeHealthDiagnostics").mockResolvedValue(
    new Blob(['{"bundle_version":"1"}'], { type: "application/json" }),
  );
  vi.spyOn(systemHealthApi, "clearAnalysisCache").mockResolvedValue({
    deleted_entries: 5,
    freed_bytes: 128 * 1024 * 1024,
    scope: "all",
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("EngineDoctorPanel", () => {
  it("shows loading state then renders READY, DEGRADED, NOT_BUILT, MISSING statuses and hides recommendations when empty", async () => {
    let resolveHealth: (data: RuntimeHealthReport) => void = () => {};
    vi.mocked(systemHealthApi.getRuntimeHealth).mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveHealth = resolve;
        }),
    );

    const { rerender } = render(<EngineDoctorPanel />);
    expect(screen.getByRole("status")).toBeInTheDocument();

    resolveHealth(makeReport());
    expect(await screen.findByText("DEGRADED")).toBeInTheDocument();
    expect(screen.getAllByText("READY").length).toBeGreaterThanOrEqual(3);
    expect(screen.getByText("NOT_BUILT")).toBeInTheDocument();
    expect(screen.getByText("MISSING")).toBeInTheDocument();

    expect(screen.getByText("27.1.1")).toBeInTheDocument();
    expect(screen.getByText("linux / arm64")).toBeInTheDocument();
    expect(screen.getByText("8.0 GB")).toBeInTheDocument();
    expect(screen.getByText("512.0 MB")).toBeInTheDocument();
    expect(screen.getByText("shadowlens/sandbox-deep:latest")).toBeInTheDocument();
    expect(screen.getByText("1.90.0")).toBeInTheDocument();
    expect(screen.getByText("acme-pack")).toBeInTheDocument();
    expect(screen.getByText("Incompatible (requires >=2.0.0)")).toBeInTheDocument();
    expect(screen.getByText("Pack targets core >=2.0.0")).toBeInTheDocument();
    expect(screen.getByText("3 entries · 96.0 MB")).toBeInTheDocument();
    expect(
      screen.getByText("Build the deep sandbox profile to enable CodeQL and Joern."),
    ).toBeInTheDocument();

    vi.mocked(systemHealthApi.getRuntimeHealth).mockResolvedValueOnce(
      makeReport({
        overall_status: "READY",
        recommendations: [],
        docker: {
          available: false,
          status: "NOT_AVAILABLE",
          server_version: null,
          os_type: null,
          architecture: null,
          mem_total_bytes: null,
          cpus: null,
          error: "Docker daemon unreachable",
        },
      }),
    );
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Refresh" }));

    expect(await screen.findByText("NOT_AVAILABLE")).toBeInTheDocument();
    expect(screen.getByText("Docker daemon unreachable")).toBeInTheDocument();
    expect(screen.queryByText("Recommendations")).toBeNull();
    rerender(<EngineDoctorPanel />);
  });

  it("copies sandbox build command to clipboard with toast feedback", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    render(<EngineDoctorPanel />);
    const deepRow = (await screen.findByText("shadowlens/sandbox-deep:latest")).closest("tr");
    expect(deepRow).not.toBeNull();

    await user.click(within(deepRow!).getByRole("button", { name: "Copy command" }));

    expect(writeText).toHaveBeenCalledWith(
      "docker build -t shadowlens/sandbox-deep:latest docker/sandbox/deep",
    );
    expect(toastSpies.success).toHaveBeenCalledWith("Build command copied for deep");
  });

  it("exports diagnostics bundle as shadowlens-diagnostics.json", async () => {
    const user = userEvent.setup();
    const createObjectURL = vi.fn(() => "blob:mock-diagnostics");
    const revokeObjectURL = vi.fn();
    Object.defineProperty(URL, "createObjectURL", { value: createObjectURL, configurable: true });
    Object.defineProperty(URL, "revokeObjectURL", { value: revokeObjectURL, configurable: true });

    let downloadedName = "";
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(function (this: HTMLAnchorElement) {
        downloadedName = this.download;
      });

    render(<EngineDoctorPanel />);
    await screen.findByText("DEGRADED");
    await user.click(screen.getByRole("button", { name: "Export diagnostics" }));

    await waitFor(() => expect(systemHealthApi.exportRuntimeHealthDiagnostics).toHaveBeenCalledTimes(1));
    expect(createObjectURL).toHaveBeenCalledTimes(1);
    expect(clickSpy).toHaveBeenCalledTimes(1);
    expect(downloadedName).toBe("shadowlens-diagnostics.json");
    expect(revokeObjectURL).toHaveBeenCalledWith("blob:mock-diagnostics");
    expect(toastSpies.success).toHaveBeenCalledWith("Diagnostics bundle exported");
  });

  it("hides Clear cache for non-admin users and allows admin to confirm clearing cache", async () => {
    const user = userEvent.setup();
    const { unmount } = render(<EngineDoctorPanel />);
    await screen.findByText("Analysis cache");
    expect(screen.queryByRole("button", { name: "Clear cache" })).toBeNull();
    unmount();

    auth.isAdmin = true;
    auth.user = { id: "admin-1", role: "admin" };
    render(<EngineDoctorPanel />);
    await screen.findByText("Analysis cache");

    await user.click(screen.getByRole("button", { name: "Clear cache" }));
    expect(screen.getByText("Clear all cached analysis artifacts?")).toBeInTheDocument();
    expect(systemHealthApi.clearAnalysisCache).not.toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: "Confirm clear" }));
    await waitFor(() => expect(systemHealthApi.clearAnalysisCache).toHaveBeenCalledTimes(1));
    expect(toastSpies.success).toHaveBeenCalledWith(
      "Cleared 5 cache entries (128.0 MB freed)",
    );
    expect(systemHealthApi.getRuntimeHealth).toHaveBeenCalledTimes(3);
  });

  it("renders semantic_cache entries, KB/MB size, hit rate, and hits/misses when present and hides it when absent", async () => {
    const user = userEvent.setup();
    vi.mocked(systemHealthApi.getRuntimeHealth).mockResolvedValueOnce(
      makeReport({
        semantic_cache: {
          status: "READY",
          entries: 42,
          size_bytes: 4096,
          hits: 30,
          misses: 10,
          hit_rate: 0.75,
          db_path: "semantic_cache.sqlite",
        },
      }),
    );

    render(<EngineDoctorPanel />);
    const heading = await screen.findByText("Semantic cache");
    const semanticBlock = heading.closest("div")?.parentElement;
    expect(semanticBlock).not.toBeNull();
    expect(within(semanticBlock!).getByText("semantic_cache.sqlite")).toBeInTheDocument();
    expect(within(semanticBlock!).getByText("42")).toBeInTheDocument();
    expect(within(semanticBlock!).getByText("4.0 KB")).toBeInTheDocument();
    expect(within(semanticBlock!).getByText("75.0%")).toBeInTheDocument();
    expect(within(semanticBlock!).getByText("30 / 10")).toBeInTheDocument();

    vi.mocked(systemHealthApi.getRuntimeHealth).mockResolvedValueOnce(
      makeReport({
        semantic_cache: {
          status: "READY",
          entries: 120,
          size_bytes: 2 * 1024 * 1024,
          hits: 1,
          misses: 3,
          hit_rate: 0.25,
        },
      }),
    );
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("2.0 MB")).toBeInTheDocument();
    expect(screen.getByText("25.0%")).toBeInTheDocument();

    vi.mocked(systemHealthApi.getRuntimeHealth).mockResolvedValueOnce(makeReport());
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(screen.queryByText("Semantic cache")).toBeNull());
  });

  it("keeps EN and ZH system locale key parity for engineDoctor* keys", () => {
    const enRecord = enSystem as Record<string, string>;
    const zhRecord = zhSystem as Record<string, string>;
    const isDoctorKey = (key: string) => key.startsWith("engineDoctor");

    const enKeys = Object.keys(enRecord).filter(isDoctorKey).sort();
    const zhKeys = Object.keys(zhRecord).filter(isDoctorKey).sort();

    expect(enKeys.length).toBeGreaterThan(0);
    expect(enKeys).toEqual(zhKeys);

    for (const key of enKeys) {
      expect(enRecord[key].trim().length).toBeGreaterThan(0);
      expect(zhRecord[key].trim().length).toBeGreaterThan(0);
      expect(extractPlaceholders(enRecord[key])).toEqual(extractPlaceholders(zhRecord[key]));
    }
  });
});
