import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import { TriageMemoryPanel } from "@/components/audit/TriageMemoryPanel";
import { EngineDoctorPanel } from "@/components/system/EngineDoctorPanel";
import * as agentTasksApi from "@/shared/api/agentTasks";
import { apiClient } from "@/shared/api/serverClient";
import { systemHealthApi, type RuntimeHealthReport } from "@/shared/api/systemHealth";
import { FindingsPanel } from "../components/FindingsPanel";
import { StatsPanel } from "../components/StatsPanel";
import { VerificationPacketCard } from "../components/VerificationPacketCard";
import { finding, task } from "./fixtures";

const toastSpies = vi.hoisted(() => ({
  success: vi.fn(),
  error: vi.fn(),
}));

vi.mock("sonner", () => ({
  toast: toastSpies,
}));

vi.mock("@/shared/context/AuthContext", () => ({
  useAuth: () => ({ isAdmin: false, user: { id: "u-1", role: "member" } }),
}));

function makeDoctorReport(overrides: Partial<RuntimeHealthReport> = {}): RuntimeHealthReport {
  return {
    checked_at: "2026-12-30T18:00:00Z",
    overall_status: "READY",
    docker: {
      available: true,
      status: "READY",
      server_version: "27.4.0",
      os_type: "linux",
      architecture: "arm64",
      mem_total_bytes: 8 * 1024 * 1024 * 1024,
      cpus: 4,
      error: null,
    },
    sandbox_profiles: [
      {
        profile: "base",
        image: "deepaudit/sandbox-base:latest",
        published_image: null,
        status: "READY",
        local_tag_present: true,
        published_tag_present: false,
        size_bytes: 400 * 1024 * 1024,
        build_command: "bash docker/sandbox/build.sh base",
        features: "Python, Node.js",
      },
    ],
    cli_tools: [{ name: "semgrep", status: "READY", version: "1.95.0", source: "host" }],
    extension_pack: {
      loaded: false,
      enabled: false,
      pack_id: null,
      version: null,
    },
    analysis_cache: {
      root_configured: true,
      total_entries: 0,
      ready_entries: 0,
      corrupt_entries: 0,
      total_bytes: 0,
      ttl_days: 30,
      by_engine: {},
    },
    recommendations: [],
    ...overrides,
  };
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

describe("v28 VerificationPacketCard live HTTP proof & patch badges", () => {
  it("renders tier_a_live_verified HTTP proof with curl copy and collapsible Burp Repeater request/response", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    const curl = "curl -i -sS -X GET 'http://127.0.0.1:18080/api/items?id=1'";
    const burpReq = "GET /api/items?id=1 HTTP/1.1\r\nHost: 127.0.0.1:18080\r\n\r\n";
    const burpResp = "HTTP/1.1 200\r\n\r\n{\"leaked\":true}";

    const liveFinding = finding({
      id: "f-live-http-1",
      task_id: "task-v28",
      verification_tier: "tier_a_live_verified",
      verification_status: "live_confirmed",
      verification_artifact: {
        kind: "sandbox_executed",
        not_executed: false,
        format: "curl",
        curl_command: curl,
        burp_request: burpReq,
        burp_response: burpResp,
        shared_live_verified: true,
        shared_live_proof: {
          method: "GET",
          url: "http://127.0.0.1:18080/api/items?id=1",
          status_code: 200,
          response_excerpt: "{\"leaked\":true}",
          session_id: "sess-1",
          port: 18080,
        },
      } as unknown as agentTasksApi.VerificationArtifact,
    });

    render(<VerificationPacketCard finding={liveFinding} taskId="task-v28" />);

    const proofBlock = document.querySelector("[data-live-http-proof]") as HTMLElement;
    expect(proofBlock).not.toBeNull();
    expect(within(proofBlock).getByText("Live HTTP Proof")).toBeInTheDocument();
    expect(within(proofBlock).getByText("GET")).toBeInTheDocument();
    expect(within(proofBlock).getByText("http://127.0.0.1:18080/api/items?id=1")).toBeInTheDocument();
    expect(within(proofBlock).getByText("HTTP 200")).toBeInTheDocument();

    await user.click(within(proofBlock).getByRole("button", { name: "Copy curl" }));
    expect(writeText).toHaveBeenCalledWith(curl);
    expect(toastSpies.success).toHaveBeenCalled();

    const burpDetails = document.querySelector("[data-burp-repeater]") as HTMLDetailsElement;
    expect(burpDetails).not.toBeNull();
    expect(burpDetails.open).toBe(false);

    await user.click(within(burpDetails).getByText("Burp Repeater raw request / response"));
    expect(burpDetails.open).toBe(true);
    expect(within(burpDetails).getByText(/GET \/api\/items\?id=1 HTTP\/1\.1/)).toBeInTheDocument();
    expect(within(burpDetails).getByText(/leaked/)).toBeInTheDocument();

    await user.click(within(burpDetails).getByRole("button", { name: "Copy Request" }));
    expect(writeText).toHaveBeenCalledWith(burpReq);
    await user.click(within(burpDetails).getByRole("button", { name: "Copy Response" }));
    expect(writeText).toHaveBeenCalledWith(burpResp);
  });

  it("renders patch_verified with Auto-Repaired badge and patch_failed / patch_apply_error badges", () => {
    const repairedFinding = finding({
      id: "f-patch-repaired",
      task_id: "task-v28",
      verification_tier: "tier_a_live_verified",
      finding_metadata: {
        patch_verification: {
          finding_id: "f-patch-repaired",
          patch_status: "patch_verified",
          before_exploit_succeeded: true,
          after_exploit_blocked: true,
          tests_passed: true,
          duration_ms: 810,
          summary_excerpt: "Blocked after 1-round LLM patch repair",
          language: "python",
          repaired: true,
        } as agentTasksApi.PatchVerificationOutcome & { repaired: boolean },
      },
    });

    const { rerender } = render(
      <VerificationPacketCard finding={repairedFinding} taskId="task-v28" />,
    );
    const verifiedStrip = document.querySelector('[data-patch-status="patch_verified"]')!;
    expect(verifiedStrip).toHaveTextContent("Patch Verified");
    expect(verifiedStrip.querySelector('[data-patch-repaired="true"]')).toHaveTextContent(
      "Auto-Repaired",
    );
    expect(verifiedStrip).toHaveTextContent("Blocked after 1-round LLM patch repair");

    const failedFinding = finding({
      id: "f-patch-failed",
      task_id: "task-v28",
      verification_tier: "tier_b_script",
      finding_metadata: {
        patch_status: "patch_failed",
        patch_repaired: false,
        patch_summary: "PoC still reproduced after patch",
      },
    });
    rerender(<VerificationPacketCard finding={failedFinding} taskId="task-v28" />);
    const failedStrip = document.querySelector('[data-patch-status="patch_failed"]')!;
    expect(failedStrip).toHaveTextContent("Patch Failed");
    expect(failedStrip.querySelector('[data-patch-repaired="true"]')).toBeNull();
    expect(failedStrip).toHaveTextContent("PoC still reproduced after patch");

    const applyErrFinding = finding({
      id: "f-patch-apply-err",
      task_id: "task-v28",
      verification_tier: "tier_b_script",
      finding_metadata: {
        patch_status: "patch_apply_error",
        patch_summary: "Hunk context does not match target file",
      },
    });
    rerender(<VerificationPacketCard finding={applyErrFinding} taskId="task-v28" />);
    const applyErrStrip = document.querySelector('[data-patch-status="patch_apply_error"]')!;
    expect(applyErrStrip).toHaveTextContent("Patch Apply Error");
    expect(applyErrStrip).toHaveTextContent("Hunk context does not match target file");
  });
});

describe("v28 FindingsPanel patch badges & StatsPanel telemetry/shared app", () => {
  it("surfaces compact patch_status and Auto-Repaired badges on FindingsPanel rows", () => {
    const f1 = finding({
      id: "f-row-1",
      title: "SQL Injection in Search",
      verification_tier: "tier_a_live_verified",
      critic_verdict: "accepted",
      finding_metadata: {
        patch_status: "patch_verified",
        patch_repaired: true,
      },
    });
    const f2 = finding({
      id: "f-row-2",
      title: "SSRF in Webhook",
      verification_tier: "tier_a_poc",
      critic_verdict: "accepted",
      finding_metadata: {
        patch_status: "patch_failed",
      },
    });

    const { container } = render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <FindingsPanel
          findings={[f1, f2]}
          legacy={false}
          canTriage={false}
          focusId={null}
          refresh={vi.fn()}
          taskId="task-v28"
        />
      </MemoryRouter>,
    );

    expect(container.querySelector('[data-finding-patch-status="patch_verified"]')).toHaveTextContent(
      "Patch Verified",
    );
    expect(container.querySelector('[data-finding-patch-repaired="true"]')).toHaveTextContent(
      "Auto-Repaired",
    );
    expect(container.querySelector('[data-finding-patch-status="patch_failed"]')).toHaveTextContent(
      "Patch Failed",
    );
  });

  it("renders stage_telemetry Critic/Verifier funnel and shared_live_app readiness in StatsPanel", () => {
    const v28Task = task({
      repo_stats: {
        stage_telemetry: {
          eta_seconds: 12,
          critic_funnel: {
            candidates: 14,
            hard_gate_passed: 9,
            accepted: 4,
            downgraded: 2,
            rejected_fp: 3,
            arbitrated: 1,
          },
          verification_breakdown: {
            tier_a_live_verified: 2,
            tier_a_poc: 1,
            tier_b_script: 1,
            tier_c_static: 0,
            unreproducible: 1,
            unverified: 0,
            dual_proof_verified: 1,
          },
        },
        shared_live_app: {
          status: "ready",
          framework: "fastapi",
          entrypoint: "app.main:app",
          routes_hint: ["/health", "/api/items", "/api/users"],
        },
      },
    });

    const { container, rerender } = render(
      <StatsPanel task={v28Task} findings={null} onFindings={vi.fn()} />,
    );

    const funnel = container.querySelector("[data-stage-telemetry-funnel]") as HTMLElement;
    expect(funnel).not.toBeNull();
    expect(funnel).toHaveTextContent("Candidates 14");
    expect(funnel).toHaveTextContent("Hard Gate 9");
    expect(funnel).toHaveTextContent("Accepted 4");
    expect(funnel).toHaveTextContent("Downgraded 2");
    expect(funnel).toHaveTextContent("Rejected 3");
    expect(funnel).toHaveTextContent("Arbitrated 1");
    expect(funnel).toHaveTextContent("Live 2");
    expect(funnel).toHaveTextContent("Unrepro 1");

    const liveApp = container.querySelector("[data-shared-live-app]") as HTMLElement;
    expect(liveApp).not.toBeNull();
    expect(liveApp.querySelector('[data-shared-live-app-status="ready"]')).toHaveTextContent(
      "Ready",
    );
    expect(liveApp).toHaveTextContent("fastapi");
    expect(liveApp).toHaveTextContent("app.main:app");
    expect(liveApp).toHaveTextContent("3 routes");

    const unavailableTask = task({
      repo_stats: {
        shared_live_app: {
          status: "unavailable",
          framework: "flask",
          error: "Port bind timed out",
        },
      },
    });
    rerender(<StatsPanel task={unavailableTask} findings={null} onFindings={vi.fn()} />);
    expect(container.querySelector("[data-stage-telemetry-funnel]")).toBeNull();
    expect(container.querySelector('[data-shared-live-app-status="unavailable"]')).toHaveTextContent(
      "Unavailable",
    );
    expect(container.querySelector("[data-shared-live-app]")).toHaveTextContent(
      "Port bind timed out",
    );
  });
});

describe("v28 TriageMemoryPanel", () => {
  it("lists triage memories, deletes an entry, and handles empty state", async () => {
    const user = userEvent.setup();
    const getSpy = vi.spyOn(apiClient, "get").mockResolvedValueOnce({
      data: {
        project_id: "proj-1",
        total: 2,
        items: [
          {
            id: 101,
            project_id: "proj-1",
            cwe_id: "CWE-89",
            file_path: "app/db.py",
            symbol_name: "run_query",
            verdict: "false_positive",
            triage_reason: "strict_allowlist",
            note: "Validated against static enum",
            updated_at: 1767052800,
          },
          {
            id: 102,
            project_id: "proj-1",
            cwe_id: "CWE-78",
            file_path: "app/exec.py",
            symbol_name: "run_cmd",
            verdict: "confirmed",
            triage_reason: "true_exploit",
            note: "Direct subprocess shell=True",
            updated_at: 1767052900,
          },
        ],
      },
    });
    const deleteSpy = vi.spyOn(apiClient, "delete").mockResolvedValueOnce({
      data: { deleted: true, project_id: "proj-1", entry_id: 101 },
    });

    const { rerender } = render(<TriageMemoryPanel projectId="proj-1" canDelete />);
    expect(await screen.findByText("CWE-89")).toBeInTheDocument();
    expect(screen.getByText("CWE-78")).toBeInTheDocument();
    expect(screen.getByText("Validated against static enum")).toBeInTheDocument();
    expect(getSpy).toHaveBeenCalledWith(
      "/projects/proj-1/triage-memory",
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );

    await user.click(screen.getByRole("button", { name: "Delete triage memory #101" }));
    await waitFor(() =>
      expect(deleteSpy).toHaveBeenCalledWith("/projects/proj-1/triage-memory/101"),
    );
    await waitFor(() => expect(screen.queryByText("CWE-89")).toBeNull());
    expect(screen.getByText("CWE-78")).toBeInTheDocument();
    expect(toastSpies.success).toHaveBeenCalledWith("Triage memory entry deleted");

    vi.spyOn(apiClient, "get").mockResolvedValueOnce({
      data: { project_id: "proj-1", total: 0, items: [] },
    });
    rerender(<TriageMemoryPanel projectId="proj-2" canDelete />);
    expect(await screen.findByText("No triage memories recorded for this project yet.")).toBeVisible();
  });

  it("surfaces load and delete errors instead of swallowing them", async () => {
    const user = userEvent.setup();
    vi.spyOn(apiClient, "get").mockRejectedValueOnce(new Error("triage endpoint down"));
    render(<TriageMemoryPanel projectId="proj-err" canDelete />);
    expect(await screen.findByRole("alert")).toHaveTextContent("triage endpoint down");

    vi.spyOn(apiClient, "get").mockResolvedValueOnce({
      data: {
        project_id: "proj-err",
        total: 1,
        items: [
          {
            id: 7,
            project_id: "proj-err",
            cwe_id: "CWE-22",
            verdict: "false_positive",
          },
        ],
      },
    });
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("CWE-22")).toBeInTheDocument();

    vi.spyOn(apiClient, "delete").mockRejectedValueOnce(new Error("delete forbidden"));
    await user.click(screen.getByRole("button", { name: "Delete triage memory #7" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("delete forbidden");
    expect(screen.getByText("CWE-22")).toBeInTheDocument();
    expect(toastSpies.error).toHaveBeenCalledWith("delete forbidden");
  });
});

describe("v28 EngineDoctorPanel web runtimes & LLM provider summary", () => {
  it("renders sandbox_web_runtimes and llm_provider_summary cleanly without secrets", async () => {
    vi.spyOn(systemHealthApi, "getRuntimeHealth").mockResolvedValueOnce(
      makeDoctorReport({
        sandbox_web_runtimes: {
          image: "deepaudit/sandbox-base:latest",
          status: "degraded",
          image_present: true,
          runtimes: {
            fastapi: true,
            uvicorn: true,
            flask: true,
            starlette: true,
            httpx: false,
            node: true,
          },
          missing: ["httpx"],
          error: null,
        },
        llm_provider_summary: {
          provider: "openai",
          model: "gpt-4.1",
          model_configured: true,
          api_key_configured: true,
          custom_endpoint_configured: true,
          allow_custom_endpoints: false,
          endpoint_allowlist_configured: true,
          ollama_endpoint_configured: false,
          configured_provider_keys: ["deepseek", "openai"],
        },
      }),
    );

    render(<EngineDoctorPanel />);

    const webSection = (await screen.findByText("Sandbox web runtimes")).closest("section")!;
    expect(webSection).toHaveAttribute("data-sandbox-web-runtimes");
    expect(within(webSection).getByText("DEGRADED")).toBeInTheDocument();
    expect(within(webSection).getByText("Missing runtimes: httpx")).toBeInTheDocument();
    for (const rt of ["fastapi", "uvicorn", "flask", "starlette", "httpx", "node"]) {
      expect(webSection.querySelector(`[data-web-runtime="${rt}"]`)).not.toBeNull();
    }
    expect(webSection.querySelector('[data-web-runtime="fastapi"]')).toHaveTextContent("Installed");
    expect(webSection.querySelector('[data-web-runtime="httpx"]')).toHaveTextContent("Missing");

    const llmSection = screen.getByText("LLM provider readiness").closest("section")!;
    expect(llmSection).toHaveAttribute("data-llm-provider-summary");
    expect(within(llmSection).getByText("openai")).toBeInTheDocument();
    expect(within(llmSection).getByText("gpt-4.1")).toBeInTheDocument();
    expect(within(llmSection).getByText("Configured · Blocked")).toBeInTheDocument();
    expect(within(llmSection).getByText("deepseek, openai")).toBeInTheDocument();
  });
});
