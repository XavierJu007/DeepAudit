import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, useLocation } from "react-router-dom";
import i18n from "@/i18n";
import enAgent from "@/i18n/locales/en/agent";
import zhAgent from "@/i18n/locales/zh/agent";
import * as agentTasksApi from "@/shared/api/agentTasks";
import * as obsApi from "@/shared/api/observabilityLab";
import SettingsPage from "@/pages/Settings";
import { FindingsPanel } from "../components/FindingsPanel";
import { StatsPanel, parseKvCacheTelemetry, parsePhaseTimingsMs } from "../components/StatsPanel";
import { TelemetryHeatmapPanel } from "../components/TelemetryHeatmapPanel";
import {
  VerificationPacketCard,
  buildSplitDiffRows,
  isUnifiedDiff,
  parseUnifiedDiff,
} from "../components/VerificationPacketCard";
import { finding, task } from "./fixtures";

const toastSpies = vi.hoisted(() => ({
  success: vi.fn(),
  error: vi.fn(),
}));

vi.mock("sonner", () => ({
  toast: toastSpies,
}));

vi.mock("@/components/system/SystemConfig", () => ({
  SystemConfig: () => <div data-testid="panel-config">SystemConfig</div>,
}));
vi.mock("@/components/settings/RoleModelRoutingCard", () => ({
  RoleModelRoutingCard: () => <div data-testid="panel-role-routing">RoleModelRoutingCard</div>,
}));
vi.mock("@/components/database/DatabaseManager", () => ({
  DatabaseManager: () => <div data-testid="panel-data">DatabaseManager</div>,
}));
vi.mock("@/components/system/EngineDoctorPanel", () => ({
  EngineDoctorPanel: () => <div data-testid="panel-doctor">EngineDoctorPanel</div>,
}));
vi.mock("@/components/system/MCPConfigPanel", () => ({
  MCPConfigPanel: () => <div data-testid="panel-mcp">MCPConfigPanel</div>,
}));
vi.mock("@/components/system/NornelleIntegrationPanel", () => ({
  NornelleIntegrationPanel: () => <div data-testid="panel-nornelle">NornelleIntegrationPanel</div>,
}));

const SAMPLE_UNIFIED_DIFF = [
  "--- a/app/search.py",
  "+++ b/app/search.py",
  "@@ -10,4 +10,5 @@ def search(q):",
  " db = get_db()",
  "-rows = db.execute(f\"SELECT * FROM items WHERE name = '{q}'\")",
  "+rows = db.execute(\"SELECT * FROM items WHERE name = ?\", (q,))",
  "+audit_log(len(rows))",
  " return rows",
].join("\n");

const ADDED_V30_KEYS = [
  "nornelleVerifyPackLabel",
  "externalVerifyPackLabel",
  "nornelleSettingsLink",
  "externalVerificationVerdict",
  "browserLiveProofLabel",
  "browserLiveProofConfirmed",
  "browserLiveProofUnconfirmed",
  "browserLiveProofCanary",
  "browserLiveProofDialog",
  "browserLiveProofDomMatch",
  "sanitizerBypassProvenLabel",
  "sanitizerSoundLabel",
  "sanitizerSurvivingPayloads",
  "sanitizerTestedPayloads",
  "patchDiffTitle",
  "patchDiffModeUnified",
  "patchDiffModeSplit",
  "patchDiffCopy",
  "patchDiffCopied",
  "patchDiffDownload",
  "patchDiffViewAria",
  "patchDiffOriginalCol",
  "patchDiffPatchedCol",
  "phaseTimingWaterfallHeading",
  "phaseTimingTotal",
  "kvCacheTelemetryHeading",
  "kvCacheHitRate",
  "kvCacheSavedTokens",
  "kvCachePromptCached",
  "kvCacheTieredSlices",
  "kvCacheCalls",
  "phaseLabelWaveWall",
] as const;

function LocationProbe() {
  const loc = useLocation();
  return <div data-testid="location-search">{loc.search}</div>;
}

function extractPlaceholders(value: string): string[] {
  return [...value.matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1]).sort();
}

beforeEach(async () => {
  await i18n.changeLanguage("en-US");
  toastSpies.success.mockClear();
  toastSpies.error.mockClear();
  vi.spyOn(agentTasksApi, "getAgentFindingReviews").mockResolvedValue([]);
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("v30 Settings.tsx ?tab= query-param sync", () => {
  it("opens ?tab=nornelle and ?tab=doctor directly and updates URL on tab switches", async () => {
    const user = userEvent.setup();

    const { unmount } = render(
      <MemoryRouter
        initialEntries={["/settings?tab=nornelle&keep=1"]}
        future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
      >
        <SettingsPage />
        <LocationProbe />
      </MemoryRouter>,
    );

    expect(screen.getByTestId("panel-nornelle")).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /Nornelle Bridge/i })).toHaveAttribute(
      "aria-selected",
      "true",
    );

    await user.click(screen.getByRole("tab", { name: /Engine Doctor/i }));
    expect(screen.getByTestId("panel-doctor")).toBeInTheDocument();
    expect(screen.getByTestId("location-search")).toHaveTextContent("?tab=doctor&keep=1");
    unmount();

    const doctorView = render(
      <MemoryRouter
        initialEntries={["/settings?tab=doctor"]}
        future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
      >
        <SettingsPage />
      </MemoryRouter>,
    );
    expect(screen.getByTestId("panel-doctor")).toBeInTheDocument();
    doctorView.unmount();

    render(
      <MemoryRouter
        initialEntries={["/settings?tab=unknown_tab"]}
        future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
      >
        <SettingsPage />
      </MemoryRouter>,
    );
    expect(screen.getByTestId("panel-config")).toBeInTheDocument();
    expect(screen.getByTestId("panel-role-routing")).toBeInTheDocument();
  });
});

describe("v30 VerificationPacketCard & FindingsPanel provenance badges", () => {
  it("renders Nornelle VerifyPack, custom external source, Browser Live Proof, and Sanitizer Bypass vs Sound badges", () => {
    const bypassFinding = finding({
      id: "f-v30-bypass",
      title: "DOM XSS via sanitizer bypass",
      verification_tier: "tier_a_live_verified",
      verification_status: "live_confirmed",
      critic_verdict: "accepted",
      finding_metadata: {
        external_verification: {
          source: "nornelle",
          verifypack_id: "vp-2026-009",
          summary: "Confirmed via live verify pack (token=[REDACTED])",
          verdict: "confirmed",
        },
      },
      verification_artifact: {
        kind: "sandbox_executed",
        not_executed: false,
        format: "steps",
        verification_mode: "browser_live_proof",
        browser_live_proof: {
          confirmed: true,
          mode: "dom_xss",
          verification_tier: "tier_a_live_verified",
          evidence_summary: "Canary dialog fired on #preview",
          duration_ms: 420,
          probe_output: {
            canary: "sl-canary-881",
            dialog: "alert:sl-canary-881",
            dom_match: "<svg onload=alert(1)>",
          },
        },
        sanitizer_proof: {
          verdict: "bypassable",
          function_name: "sanitizeHtml",
          sink_kind: "xss_html",
          tested_payloads_count: 14,
          reasoning: "Blocks script tag but allows svg event handler.",
          surviving_payloads: [
            { payload: "<svg/onload=alert(1)>", reason: "event handler survives" },
          ],
        },
      } as unknown as agentTasksApi.VerificationArtifact,
    });

    const { container, rerender } = render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <VerificationPacketCard finding={bypassFinding} taskId="t-v30" />
      </MemoryRouter>,
    );

    const extBadge = container.querySelector('[data-external-verification-source="nornelle"]');
    expect(extBadge).toHaveTextContent("Nornelle VerifyPack");
    expect(extBadge).toHaveTextContent("vp-2026-009");
    const extDetail = container.querySelector("[data-external-verification-detail]") as HTMLElement;
    expect(extDetail).toHaveTextContent("Confirmed via live verify pack (token=[REDACTED])");
    expect(within(extDetail).getByRole("link", { name: /Configure Nornelle/i })).toHaveAttribute(
      "href",
      "/settings?tab=nornelle",
    );

    const browserDetail = container.querySelector("[data-browser-live-proof-detail]") as HTMLElement;
    expect(container.querySelector('[data-browser-live-proof="dom_xss"]')).toHaveTextContent(
      "Browser Live Proof",
    );
    expect(browserDetail).toHaveTextContent("Canary dialog fired on #preview");
    expect(browserDetail).toHaveTextContent("sl-canary-881");
    expect(browserDetail).toHaveTextContent("alert:sl-canary-881");
    expect(browserDetail).toHaveTextContent("<svg onload=alert(1)>");

    const sanDetail = container.querySelector(
      '[data-sanitizer-proof-detail="bypassable"]',
    ) as HTMLElement;
    expect(container.querySelector('[data-sanitizer-proof="bypassable"]')).toHaveTextContent(
      "Sanitizer Bypass Proven",
    );
    expect(sanDetail).toHaveTextContent("sanitizeHtml");
    expect(sanDetail).toHaveTextContent("14 payloads tested");
    expect(sanDetail).toHaveTextContent("<svg/onload=alert(1)>");
    expect(sanDetail).toHaveTextContent("event handler survives");

    const soundFinding = finding({
      id: "f-v30-sound",
      verification_tier: "tier_b_script",
      finding_metadata: {
        external_verification: {
          source: "burp",
          verifypack_id: "bp-77",
        },
        sanitizer_proof: {
          verdict: "sound",
          function_name: "strictEscape",
          tested_payloads_count: 20,
          reasoning: "All payloads escaped safely.",
        },
      },
    });
    rerender(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <VerificationPacketCard finding={soundFinding} taskId="t-v30" />
      </MemoryRouter>,
    );

    expect(container.querySelector('[data-external-verification-source="burp"]')).toHaveTextContent(
      "burp VerifyPack",
    );
    expect(container.querySelector('[data-sanitizer-proof="sound"]')).toHaveTextContent(
      "Sanitizer Sound",
    );
    expect(container.querySelector('[data-sanitizer-proof-detail="sound"]')).toHaveTextContent(
      "All payloads escaped safely.",
    );

    const legacyFinding = finding({
      id: "f-legacy",
      finding_metadata: null,
      verification_artifact: null,
      fix_code: null,
    });
    rerender(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <VerificationPacketCard finding={legacyFinding} legacy />
      </MemoryRouter>,
    );
    expect(container.querySelector("[data-external-verification-source]")).toBeNull();
    expect(container.querySelector("[data-browser-live-proof]")).toBeNull();
    expect(container.querySelector("[data-sanitizer-proof]")).toBeNull();
    expect(container.querySelector("[data-patch-diff-viewer]")).toBeNull();
  });

  it("surfaces compact v30 badges on FindingsPanel rows without nesting links inside buttons", () => {
    const item = finding({
      id: "f-row-v30",
      title: "Stored XSS in comments",
      verification_tier: "tier_a_live_verified",
      verification_status: "live_confirmed",
      critic_verdict: "accepted",
      finding_metadata: {
        external_verification: {
          source: "nornelle",
          verifypack_id: "vp-row-1",
        },
        sanitizer_proof: {
          verdict: "bypassable",
          surviving_payloads: ["<img src=x onerror=1>"],
        },
      },
      verification_artifact: {
        kind: "sandbox_executed",
        not_executed: false,
        format: "steps",
        verification_mode: "browser_live_proof",
        browser_live_proof: {
          confirmed: true,
          mode: "stored_xss",
        },
      } as unknown as agentTasksApi.VerificationArtifact,
    });

    const { container } = render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <FindingsPanel
          findings={[item]}
          legacy={false}
          canTriage={false}
          focusId={null}
          refresh={vi.fn()}
          taskId="t-v30"
        />
      </MemoryRouter>,
    );

    expect(container.querySelector('[data-finding-browser-live-proof="stored_xss"]')).toHaveTextContent(
      "Browser Live Proof",
    );
    expect(container.querySelector('[data-finding-sanitizer-proof="bypassable"]')).toHaveTextContent(
      "Sanitizer Bypass Proven",
    );
    const extChip = container.querySelector('[data-finding-external-verification="nornelle"]') as HTMLElement;
    expect(extChip).toHaveTextContent("vp-row-1");
    const link = within(extChip).getByRole("link", { name: "Nornelle VerifyPack" });
    expect(link).toHaveAttribute("href", "/settings?tab=nornelle");
    expect(link.closest("button")).toBeNull();
  });
});

describe("v30 Verified Patch Diff parser & viewer", () => {
  it("parses unified diffs into structured line-numbered unified and split rows", () => {
    expect(isUnifiedDiff(SAMPLE_UNIFIED_DIFF)).toBe(true);
    expect(isUnifiedDiff("print('hello')")).toBe(false);
    expect(isUnifiedDiff(null)).toBe(false);

    const unified = parseUnifiedDiff(SAMPLE_UNIFIED_DIFF);
    expect(unified.filter((r) => r.kind === "header")).toHaveLength(2);
    expect(unified.filter((r) => r.kind === "hunk")).toHaveLength(1);
    expect(unified.find((r) => r.kind === "context")).toMatchObject({ oldLine: 10, newLine: 10 });
    expect(unified.find((r) => r.kind === "remove")).toMatchObject({ oldLine: 11, newLine: null });
    expect(unified.filter((r) => r.kind === "add").map((r) => r.newLine)).toEqual([11, 12]);

    const split = buildSplitDiffRows(unified);
    const pairRows = split.filter((r) => r.kind === "pair");
    expect(pairRows).toHaveLength(4);
    expect(pairRows[1]).toMatchObject({
      left: { line: 11, type: "remove" },
      right: { line: 11, type: "add" },
    });
    expect(pairRows[2]).toMatchObject({
      left: null,
      right: { line: 12, type: "add" },
    });
  });

  it("toggles Unified / Split, shows patch_verified indicator, copies patch, and downloads .patch with revoked object URL", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });
    const origCreateObjectURL = URL.createObjectURL;
    const origRevokeObjectURL = URL.revokeObjectURL;
    const createObjectURL = vi.fn().mockReturnValue("blob:patch-test");
    const revokeObjectURL = vi.fn();
    Object.defineProperty(URL, "createObjectURL", {
      value: createObjectURL,
      configurable: true,
      writable: true,
    });
    Object.defineProperty(URL, "revokeObjectURL", {
      value: revokeObjectURL,
      configurable: true,
      writable: true,
    });
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => undefined);

    try {
      const patchedFinding = finding({
        id: "f-patch-diff-1",
        file_path: "app/search.py",
        verification_tier: "tier_a_live_verified",
        fix_code: SAMPLE_UNIFIED_DIFF,
        finding_metadata: {
          patch_verification: {
            finding_id: "f-patch-diff-1",
            patch_status: "patch_verified",
            before_exploit_succeeded: true,
            after_exploit_blocked: true,
            tests_passed: true,
            duration_ms: 520,
            summary_excerpt: "Verified fixed",
            language: "python",
          },
        },
      });

      const { container } = render(
        <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
          <VerificationPacketCard finding={patchedFinding} taskId="t-v30" />
        </MemoryRouter>,
      );

      const viewer = container.querySelector("[data-patch-diff-viewer]") as HTMLElement;
      expect(viewer).not.toBeNull();
      expect(viewer.querySelector('[data-patch-diff-verified="true"]')).toHaveTextContent(
        "Patch Verified",
      );
      expect(viewer.querySelector('[data-patch-diff-mode="unified"]')).not.toBeNull();

      await user.click(within(viewer).getByRole("tab", { name: "Split" }));
      expect(viewer.querySelector('[data-patch-diff-mode="split"]')).not.toBeNull();
      expect(within(viewer).getByText("Original")).toBeInTheDocument();
      expect(within(viewer).getByText("Patched")).toBeInTheDocument();

      await user.click(within(viewer).getByRole("button", { name: "Copy Patch" }));
      expect(writeText).toHaveBeenCalledWith(SAMPLE_UNIFIED_DIFF);
      expect(toastSpies.success).toHaveBeenCalled();

      await user.click(within(viewer).getByRole("button", { name: "Download .patch" }));
      expect(createObjectURL).toHaveBeenCalledTimes(1);
      expect(clickSpy).toHaveBeenCalledTimes(1);
      expect(revokeObjectURL).toHaveBeenCalledWith("blob:patch-test");
    } finally {
      Object.defineProperty(URL, "createObjectURL", {
        value: origCreateObjectURL,
        configurable: true,
        writable: true,
      });
      Object.defineProperty(URL, "revokeObjectURL", {
        value: origRevokeObjectURL,
        configurable: true,
        writable: true,
      });
    }
  });
});

describe("v30 Phase Timing Waterfall & KV-Cache Savings", () => {
  it("parses phase timings in canonical order and normalizes KV-cache ratios", () => {
    const parsed = parsePhaseTimingsMs({
      reporting: 500,
      snapshot: 200,
      critic: 300,
      wave_wall_ms: 250,
    });
    expect(parsed?.entries.map((e) => e.key)).toEqual(["snapshot", "critic", "reporting"]);
    expect(parsed?.totalMs).toBe(1000);
    expect(parsed?.wallMs).toBe(250);
    expect(parsed?.entries.map((e) => e.percent)).toEqual([20, 30, 50]);

    expect(parsePhaseTimingsMs(null)).toBeNull();
    expect(parsePhaseTimingsMs({})).toBeNull();

    expect(
      parseKvCacheTelemetry({
        prompt_tokens: 20000,
        cached_tokens: 8000,
        cache_hit_ratio: 0.4,
        estimated_saved_tokens: 8000,
        tiered_fast_slices: 5,
        tiered_deep_slices: 2,
      }),
    ).toMatchObject({
      hitRatioPercent: 40,
      estimatedSavedTokens: 8000,
      tieredFastSlices: 5,
      tieredDeepSlices: 2,
    });
    expect(parseKvCacheTelemetry(null)).toBeNull();
  });

  it("renders waterfall & KV-cache telemetry in StatsPanel and TelemetryHeatmapPanel with graceful legacy fallback", async () => {
    const phaseTimings = {
      snapshot: 400,
      route_matrix: 600,
      hunter: 3000,
      wave_wall_ms: 650,
    };
    const kvCache = {
      prompt_tokens: 50000,
      cached_tokens: 22500,
      cache_hit_ratio: 0.45,
      estimated_saved_tokens: 22500,
      tiered_fast_slices: 6,
      tiered_deep_slices: 3,
      calls_count: 18,
    };

    const { container, rerender } = render(
      <StatsPanel
        task={task({
          repo_stats: {
            phase_timings_ms: phaseTimings,
            kv_cache_telemetry: kvCache,
          },
        })}
        findings={null}
        onFindings={vi.fn()}
      />,
    );

    const waterfall = container.querySelector("[data-phase-timing-waterfall]") as HTMLElement;
    expect(waterfall).not.toBeNull();
    expect(waterfall).toHaveTextContent("Wall 650ms");
    expect(waterfall.querySelector('[data-phase-timing-row="hunter"]')).toHaveTextContent(
      "3.0s 75%",
    );
    expect(waterfall.querySelector('[data-phase-timing-row="snapshot"]')).toHaveTextContent(
      "400ms 10%",
    );

    const kvBlock = container.querySelector("[data-kv-cache-telemetry]") as HTMLElement;
    expect(kvBlock).not.toBeNull();
    expect(kvBlock).toHaveTextContent("45.0%");
    expect(kvBlock).toHaveTextContent("22.5k");
    expect(kvBlock).toHaveTextContent("Fast 6 · Deep 3");
    expect(kvBlock).toHaveTextContent("18 calls");

    rerender(<StatsPanel task={task({ repo_stats: null })} findings={null} onFindings={vi.fn()} />);
    expect(container.querySelector("[data-phase-timing-waterfall]")).toBeNull();
    expect(container.querySelector("[data-kv-cache-telemetry]")).toBeNull();

    vi.spyOn(obsApi, "getTaskTelemetryHeatmap").mockResolvedValueOnce({
      task_id: "t-v30",
      status: "completed",
      duration_ms: 4000,
      tokens_used: 50000,
      tokens_prompt: 45000,
      tokens_completion: 5000,
      tokens_cached: 22500,
      stage_breakdown: [],
      role_breakdown: [],
      slice_heatmap: [],
      slow_tools: [],
      efficiency: {
        tokens_per_active_finding: 25000,
        cache_hit_ratio: 0.45,
        slices_skipped_memory: 0,
        estimated_tokens_saved: 22500,
        memory_cache_hits: 0,
        memory_reused_files: 0,
      },
    });

    const heatmapView = render(
      <TelemetryHeatmapPanel
        taskId="t-v30"
        phaseTimingsMs={phaseTimings}
        kvCacheTelemetry={kvCache}
        defaultExpanded
      />,
    );
    await waitFor(() => expect(obsApi.getTaskTelemetryHeatmap).toHaveBeenCalledTimes(1));
    expect(heatmapView.container.querySelector("[data-phase-timing-waterfall]")).not.toBeNull();
    expect(heatmapView.container.querySelector("[data-kv-cache-telemetry]")).toHaveTextContent(
      "Fast 6 · Deep 3",
    );
  });
});

describe("v30 EN/ZH i18n key & placeholder parity", () => {
  it("keeps exact key existence and placeholder parity for all newly added agent keys", () => {
    const enRecord = enAgent as Record<string, string>;
    const zhRecord = zhAgent as Record<string, string>;

    for (const key of ADDED_V30_KEYS) {
      expect(typeof enRecord[key], `missing EN key ${key}`).toBe("string");
      expect(typeof zhRecord[key], `missing ZH key ${key}`).toBe("string");
      expect(enRecord[key].trim().length, `empty EN key ${key}`).toBeGreaterThan(0);
      expect(zhRecord[key].trim().length, `empty ZH key ${key}`).toBeGreaterThan(0);
      expect(extractPlaceholders(zhRecord[key]), `placeholder mismatch for ${key}`).toEqual(
        extractPlaceholders(enRecord[key]),
      );
    }
  });
});
