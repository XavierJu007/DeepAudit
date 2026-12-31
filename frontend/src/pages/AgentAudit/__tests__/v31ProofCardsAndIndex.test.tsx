import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import type { AgentFinding } from "@/shared/api/agentTasks";
import { StageBaselineView } from "../components/StageBaselineView";
import { VerificationPacketCard } from "../components/VerificationPacketCard";
import { finding as findingFixture, task as agentTaskFixture } from "./fixtures";

function baseFinding(overrides: Partial<AgentFinding> = {}): AgentFinding {
  return findingFixture({
    id: "finding-v31-1",
    task_id: "task-v31-1",
    vulnerability_type: "ssrf",
    title: "Test v31 finding",
    cwe_id: "CWE-918",
    verification_tier: "tier_a_live_verified",
    ...overrides,
  });
}

describe("v31 VerificationPacketCard proof cards", () => {
  it("renders OAST multi-protocol, Z3 symbolic, native crash, and ReDoS curve cards", () => {
    const finding = baseFinding({
      verification_artifact: {
        kind: "sandbox_executed",
        not_executed: false,
        format: "steps",
        oast_proof: {
          protocol: "ldap",
          protocols: ["DNS", "HTTP", "LDAP", "RMI", "TCP-SMTP"],
          token: "sl-oast-abc123",
          peer: "10.0.0.5:54321",
          hit_count: 3,
          verified: true,
          events: [
            { protocol: "dns", peer: "10.0.0.5", timestamp: "2026-12-31T04:00:00Z" },
          ],
        },
        symbolic_proof: {
          status: "sat_bypass_proven",
          solver: "z3",
          witness_input: "admin' OR '1'='1",
          unsat_core: ["len(x) > 0", "role != 'guest'"],
        },
        native_crash_proof: {
          sanitizer: "asan",
          error_type: "stack-buffer-overflow",
          frames: ["#0 parse_header parser.c:42", "#1 main main.c:18"],
        },
        redos_proof: {
          lengths: [14, 18, 22, 26],
          timings_ms: [0.66, 7.9, 95.7, null],
          growth_ratio: 12.11,
          timed_out_at: 26,
          catastrophic: true,
        },
      } as unknown as AgentFinding["verification_artifact"],
    });

    render(
      <MemoryRouter>
        <VerificationPacketCard finding={finding} taskId="task-v31-1" />
      </MemoryRouter>,
    );

    expect(document.querySelector('[data-v31-oast-proof="LDAP"]')).toBeInTheDocument();
    expect(document.querySelector('[data-v31-oast-tier="tier_a_live_verified"]')).toBeInTheDocument();
    expect(screen.getByText("sl-oast-abc123")).toBeInTheDocument();
    expect(screen.getByText("10.0.0.5:54321")).toBeInTheDocument();

    expect(document.querySelector('[data-v31-symbolic-proof="sat_bypass_proven"]')).toBeInTheDocument();
    expect(document.querySelector('[data-v31-symbolic-solver="z3"]')).toBeInTheDocument();
    expect(screen.getByText("admin' OR '1'='1")).toBeInTheDocument();

    expect(document.querySelector('[data-v31-native-crash-proof="asan"]')).toBeInTheDocument();
    expect(screen.getByText("stack-buffer-overflow")).toBeInTheDocument();
    expect(screen.getByText("#0 parse_header parser.c:42")).toBeInTheDocument();

    expect(document.querySelector('[data-v31-redos-proof="catastrophic"]')).toBeInTheDocument();
    expect(screen.getByText("12.11×")).toBeInTheDocument();
    expect(screen.getByText("26")).toBeInTheDocument();
  });

  it("omits v31 proof cards when optional fields are absent", () => {
    render(
      <MemoryRouter>
        <VerificationPacketCard finding={baseFinding()} taskId="task-v31-1" />
      </MemoryRouter>,
    );

    expect(document.querySelector("[data-v31-oast-proof]")).toBeNull();
    expect(document.querySelector("[data-v31-symbolic-proof]")).toBeNull();
    expect(document.querySelector("[data-v31-native-crash-proof]")).toBeNull();
    expect(document.querySelector("[data-v31-redos-proof]")).toBeNull();
  });
});

describe("v31 StageBaselineView IncrementalIndexStrip", () => {
  it("renders index_cache, funnel_telemetry, and incremental_summary when present", () => {
    const task = agentTaskFixture({
      repo_stats: {
        index_cache: {
          hit_ratio: 0.842,
          reused_files: 420,
          reparsed_files: 79,
          elapsed_ms: 312,
        },
        funnel_telemetry: {
          total_files: 499,
          prioritized: 120,
        },
        incremental_summary: {
          mode: "delta",
          changed_files: 12,
        },
      },
    });

    render(<StageBaselineView task={task} signals={[]} slices={[]} />);

    expect(document.querySelector("[data-v31-incremental-index-strip]")).toBeInTheDocument();
    expect(screen.getByText("84.2%")).toBeInTheDocument();
    expect(screen.getByText("420")).toBeInTheDocument();
    expect(screen.getByText("79")).toBeInTheDocument();
    expect(screen.getByText("312 ms")).toBeInTheDocument();
    expect(document.querySelector("[data-v31-funnel-telemetry]")).toBeInTheDocument();
    expect(document.querySelector("[data-v31-incremental-summary]")).toBeInTheDocument();
    expect(screen.getByText("delta")).toBeInTheDocument();
  });

  it("omits incremental index strip when optional repo_stats fields are absent", () => {
    render(<StageBaselineView task={agentTaskFixture({ repo_stats: null })} signals={[]} slices={[]} />);
    expect(document.querySelector("[data-v31-incremental-index-strip]")).toBeNull();
  });
});
