import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import enAgent from "@/i18n/locales/en/agent";
import zhAgent from "@/i18n/locales/zh/agent";
import type { AgentFinding } from "@/shared/api/agentTasks";
import { FindingsPanel } from "../components/FindingsPanel";
import { StageBaselineView } from "../components/StageBaselineView";
import { IncrementalIndexStrip } from "../components/stage-baseline/IncrementalIndexStrip";
import { VerificationPacketCard } from "../components/VerificationPacketCard";
import {
  extractCoverageFuzzerProof,
  extractMicroserviceTopologyProof,
} from "../components/verification-packet/V31ProofCards";
import { finding as findingFixture, task as agentTaskFixture } from "./fixtures";

const W4A_REQUIRED_KEYS = [
  "attackGraphOpenSource",
  "attackGraphStepTrail",
  "replayTabOastProof",
  "replayTabFuzzProof",
  "replayTabTopologyProof",
  "replayNetworkIsolated",
  "replayProofVerified",
  "replayProofNotVerified",
  "replayOastProtocols",
  "replayOastToken",
  "replayOastHits",
  "replayOastTimeline",
  "replayOastNoEvents",
  "replayFuzzMinimizedLen",
  "replayFuzzExecutions",
  "replayFuzzCoverageEdges",
  "replayFuzzCrashInputPreview",
  "replayFuzzCrashInputHex",
  "replayFuzzCopyInput",
  "replayFuzzCrashFrames",
  "replayFuzzNoDetails",
  "replayTopologyScenario",
  "replayTopologyServices",
  "replayTopologyStatusCounts",
  "replayTopologyObservations",
  "replayTopologyNoObservations",
] as const;

function extractPlaceholders(value: string): string[] {
  const matches = value.match(/\{\{[^}]+\}\}/g) ?? [];
  return [...matches].sort();
}

describe("v32 proof cards (CoverageFuzzer & MicroserviceTopology)", () => {
  it("extracts and renders CoverageFuzzerProofCard with full crash telemetry", () => {
    const f = findingFixture({
      id: "f-v32-fuzz",
      verification_tier: "tier_a_live_verified",
      verification_artifact: {
        kind: "sandbox_executed",
        not_executed: false,
        format: "steps",
        fuzz_proof: {
          verified: true,
          tier: "tier_a_live_verified",
          engine: "libfuzzer",
          sanitizer: "asan",
          error_type: "stack-buffer-overflow",
          crash_input_preview: "AAAA%n%n",
          crash_input_hex: "41414141256e256e",
          minimized_len: 8,
          executions: 12480,
          coverage_edges: 312,
          crash_frames: ["#0 parse_header parser.c:42", "#1 main main.c:18"],
        },
      } as unknown as AgentFinding["verification_artifact"],
    });

    render(
      <MemoryRouter>
        <VerificationPacketCard finding={f} taskId="task-v32" />
      </MemoryRouter>,
    );

    const card = document.querySelector('[data-v32-fuzz-proof="asan"]');
    expect(card).toBeInTheDocument();
    expect(document.querySelector('[data-v32-fuzz-verified="true"]')).toBeInTheDocument();
    expect(document.querySelector('[data-v32-fuzz-engine="libfuzzer"]')).toBeInTheDocument();
    expect(document.querySelector('[data-v32-fuzz-sanitizer="asan"]')).toBeInTheDocument();
    expect(screen.getByText("stack-buffer-overflow")).toBeInTheDocument();
    expect(screen.getByText("8 B")).toBeInTheDocument();
    expect(screen.getByText("12,480")).toBeInTheDocument();
    expect(screen.getByText("312")).toBeInTheDocument();
    expect(screen.getByText("AAAA%n%n")).toBeInTheDocument();
    expect(screen.getByText("41414141256e256e")).toBeInTheDocument();
    expect(screen.getByText("#0 parse_header parser.c:42")).toBeInTheDocument();
  });

  it("extracts and renders MicroserviceTopologyProofCard from finding_metadata", () => {
    const f = findingFixture({
      id: "f-v32-topo",
      verification_tier: "tier_a_live_verified",
      finding_metadata: {
        topology_proof: {
          verified: true,
          tier: "tier_a_live_verified",
          scenario: "toctou_coupon_race",
          services_started: ["api", "worker", "redis"],
          network_isolated: true,
          evidence: {
            concurrent_status_counts: { "200": 3, "409": 7 },
            double_spends: 2,
          },
          observations: ["3 concurrent requests returned HTTP 200"],
        },
      },
    });

    render(
      <MemoryRouter>
        <VerificationPacketCard finding={f} taskId="task-v32" />
      </MemoryRouter>,
    );

    expect(
      document.querySelector('[data-v32-topology-proof="toctou_coupon_race"]'),
    ).toBeInTheDocument();
    expect(document.querySelector('[data-v32-topology-verified="true"]')).toBeInTheDocument();
    expect(document.querySelector('[data-v32-topology-isolated="true"]')).toBeInTheDocument();
    expect(document.querySelector('[data-v32-topology-service="worker"]')).toBeInTheDocument();
    expect(screen.getByText("200: 3, 409: 7")).toBeInTheDocument();
    expect(screen.getByText("2")).toBeInTheDocument();
    expect(screen.getByText("3 concurrent requests returned HTTP 200")).toBeInTheDocument();
  });

  it("returns null when fuzz_proof and topology_proof are absent or empty", () => {
    const empty = findingFixture({
      id: "f-v32-empty",
      verification_artifact: {
        fuzz_proof: {},
        topology_proof: {},
      } as unknown as AgentFinding["verification_artifact"],
    });
    expect(extractCoverageFuzzerProof(findingFixture())).toBeNull();
    expect(extractMicroserviceTopologyProof(findingFixture())).toBeNull();
    expect(extractCoverageFuzzerProof(empty)).toBeNull();
    expect(extractMicroserviceTopologyProof(empty)).toBeNull();

    render(
      <MemoryRouter>
        <VerificationPacketCard finding={empty} taskId="task-v32" />
      </MemoryRouter>,
    );
    expect(document.querySelector("[data-v32-fuzz-proof]")).toBeNull();
    expect(document.querySelector("[data-v32-topology-proof]")).toBeNull();
  });

  it("treats explicit verified=false as unverified even when tier is tier_a_live_verified", () => {
    const contradictory = findingFixture({
      id: "f-v32-contradictory",
      verification_tier: "tier_a_live_verified",
      verification_artifact: {
        fuzz_proof: {
          verified: false,
          tier: "tier_a_live_verified",
          engine: "libfuzzer",
          sanitizer: "asan",
        },
        topology_proof: {
          verified: false,
          tier: "tier_a_live_verified",
          scenario: "cross_service_ssrf",
          services_started: ["gateway", "internal"],
        },
      } as unknown as AgentFinding["verification_artifact"],
    });
    render(
      <MemoryRouter>
        <VerificationPacketCard finding={contradictory} taskId="task-v32" />
      </MemoryRouter>,
    );
    expect(document.querySelector('[data-v32-fuzz-verified="false"]')).toBeInTheDocument();
    expect(document.querySelector('[data-v32-topology-verified="false"]')).toBeInTheDocument();
    expect(screen.queryByText("tier_a_live_verified")).toBeNull();
  });
});

describe("v32 IncrementalIndexStrip artifact_audit & slice_semantic_cache", () => {
  it("renders artifact_audit and slice_semantic_cache when present on repo_stats", () => {
    const task = agentTaskFixture({
      repo_stats: {
        artifact_audit: {
          summary: {
            artifacts_scanned: 7,
            findings_count: 4,
            critical: 1,
            high: 2,
            by_kind: {
              jvm: 2,
              python: 2,
              wasm: 1,
              dockerfile: 2,
            },
          },
        },
        slice_semantic_cache: {
          hits: 42,
          misses: 8,
          hit_ratio: 0.84,
          enabled: true,
        },
      },
    });

    render(<StageBaselineView task={task} signals={[]} slices={[]} />);

    expect(document.querySelector("[data-v31-incremental-index-strip]")).toBeInTheDocument();
    const artifact = document.querySelector("[data-v32-artifact-audit]");
    expect(artifact).toBeInTheDocument();
    expect(within(artifact as HTMLElement).getByText("7")).toBeInTheDocument();
    expect(within(artifact as HTMLElement).getByText("4")).toBeInTheDocument();
    expect(document.querySelector('[data-v32-artifact-kind="jvm"]')).toBeInTheDocument();
    expect(document.querySelector('[data-v32-artifact-kind="python"]')).toBeInTheDocument();
    expect(document.querySelector('[data-v32-artifact-kind="wasm"]')).toBeInTheDocument();
    expect(document.querySelector('[data-v32-artifact-kind="dockerfile"]')).toBeInTheDocument();

    const cache = document.querySelector("[data-v32-slice-semantic-cache]");
    expect(cache).toBeInTheDocument();
    expect(within(cache as HTMLElement).getByText("84.0%")).toBeInTheDocument();
    expect(within(cache as HTMLElement).getByText("42")).toBeInTheDocument();
    expect(within(cache as HTMLElement).getByText("8")).toBeInTheDocument();
  });

  it("renders disabled badge when slice_semantic_cache.enabled is false and omits when absent", () => {
    const { container, rerender } = render(
      <IncrementalIndexStrip
        repoStats={{
          slice_semantic_cache: { hits: 0, misses: 0, hit_ratio: 0, enabled: false },
        }}
      />,
    );
    expect(container.querySelector("[data-v32-slice-semantic-cache]")).toBeInTheDocument();
    expect(screen.getByText(/disabled|已禁用/i)).toBeInTheDocument();

    rerender(<IncrementalIndexStrip repoStats={{}} />);
    expect(container.querySelector("[data-v31-incremental-index-strip]")).toBeNull();
    expect(container.querySelector("[data-v32-artifact-audit]")).toBeNull();
    expect(container.querySelector("[data-v32-slice-semantic-cache]")).toBeNull();
  });
});

describe("v32 FindingsPanel 2,000-finding virtualization stress test", () => {
  it("renders a strictly bounded DOM subset for 2,000 synthetic findings and filters cleanly", async () => {
    const user = userEvent.setup();
    const findings: AgentFinding[] = Array.from({ length: 2000 }, (_, i) =>
      findingFixture({
        id: `stress-finding-${i}`,
        task_id: "task-stress-2k",
        title: i === 1337 ? "UniqueNeedle1337 SQL Injection" : `Synthetic Finding #${i}`,
        vulnerability_type: i % 2 === 0 ? "sql_injection" : "ssrf",
        severity: i % 10 === 0 ? "critical" : "high",
        status: "confirmed",
        critic_verdict: "accepted",
        verification_tier: "tier_a_live_verified",
        file_path: `src/module_${i % 40}/handler_${i}.ts`,
        line_start: (i % 200) + 1,
        line_end: (i % 200) + 4,
      }),
    );

    const startedAt = performance.now();
    render(
      <MemoryRouter>
        <FindingsPanel
          findings={findings}
          legacy={false}
          canTriage={false}
          focusId={null}
          refresh={vi.fn()}
          taskId="task-stress-2k"
        />
      </MemoryRouter>,
    );
    const renderMs = performance.now() - startedAt;

    const renderedArticles = document.querySelectorAll("article");
    expect(renderedArticles.length).toBe(50);
    expect(renderedArticles.length).toBeLessThan(150);
    expect(renderMs).toBeLessThan(10000);
    const confirmedBtn = document.querySelector('[data-finding-group="confirmed"]');
    expect(confirmedBtn).toBeInTheDocument();
    expect(confirmedBtn?.textContent ?? "").toMatch(/2000|2,000/);

    const searchInput = screen.getByRole("searchbox");
    await user.type(searchInput, "UniqueNeedle1337");
    expect(document.querySelectorAll("article").length).toBe(1);
    expect(screen.getByText(/UniqueNeedle1337/)).toBeInTheDocument();
  });
});

describe("v32 EN/ZH agent.ts i18n parity", () => {
  it("maintains 100% key parity, placeholder parity, and all 26 W4-A keys", () => {
    const enRecord = enAgent as Record<string, string>;
    const zhRecord = zhAgent as Record<string, string>;
    const enKeys = Object.keys(enRecord).sort();
    const zhKeys = Object.keys(zhRecord).sort();

    expect(enKeys).toEqual(zhKeys);

    for (const key of W4A_REQUIRED_KEYS) {
      expect(enRecord[key], `Missing EN key: ${key}`).toBeTruthy();
      expect(zhRecord[key], `Missing ZH key: ${key}`).toBeTruthy();
    }

    const mismatches: string[] = [];
    for (const key of enKeys) {
      const enPh = extractPlaceholders(enRecord[key] ?? "");
      const zhPh = extractPlaceholders(zhRecord[key] ?? "");
      if (JSON.stringify(enPh) !== JSON.stringify(zhPh)) {
        mismatches.push(`${key}: EN=${enPh.join(",")} ZH=${zhPh.join(",")}`);
      }
    }
    expect(mismatches).toEqual([]);
  });
});
