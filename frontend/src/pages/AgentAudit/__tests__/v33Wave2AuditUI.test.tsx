import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AxiosError, AxiosHeaders } from "axios";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import * as agentTasksApi from "@/shared/api/agentTasks";
import * as automationApi from "@/shared/api/automation";
import * as diffAndSarifApi from "@/shared/api/diffAndSarif";
import * as interactiveApi from "@/shared/api/interactiveWorkbench";
import * as obsApi from "@/shared/api/observabilityLab";
import * as researchApi from "@/shared/api/researchWorkbench";
import { apiClient } from "@/shared/api/serverClient";
import { toast } from "sonner";
import { AttackSurfaceDriftPanel } from "../components/AttackSurfaceDriftPanel";
import { resolveCodeLanguage, tokenizeCodeLine } from "../components/CodeSyntaxLine";
import { FindingsPanel } from "../components/FindingsPanel";
import { PocReplayWorkshop } from "../components/PocReplayWorkshop";
import ReportExportDialog from "../components/ReportExportDialog";
import { SteeringBar } from "../components/SteeringBar";
import { TelemetryHeatmapPanel } from "../components/TelemetryHeatmapPanel";
import { VariantSweepDialog } from "../components/VariantSweepDialog";
import { StageVerificationView } from "../components/stage-views/StageVerificationView";
import { extractLiveAuthzPanelData } from "../components/stage-views/helpers";
import { OastProofCard } from "../components/verification-packet/V31ProofCards";
import {
  DEFAULT_EXPORT_OPTIONS,
  filteredReportMarkdown,
  serializeReportJson,
} from "../reportExport";
import { finding, task } from "./fixtures";

beforeEach(async () => {
  await i18n.changeLanguage("en-US");
  vi.spyOn(toast, "success").mockImplementation(() => "");
  vi.spyOn(toast, "error").mockImplementation(() => "");
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("v33 reportExport & ReportExportDialog (w1-fe-3 F1, w1-fe-5 #3)", () => {
  it("preserves report_metadata.audit_domain when includeMetadata=false and deduplicates suppressed findings", () => {
    const raw = {
      report_metadata: {
        task_id: "t-1",
        project_name: "demo",
        audit_domain: "quality",
      },
      summary: { total_findings: 1, suppressed_count: 1 },
      findings: [
        {
          id: "f-sup-1",
          severity: "low",
          title: "Suppressed duplicate",
          suppressed: true,
          suppression_rule: { id: "r-1", status: "accepted_risk", reason: "Legacy code" },
        },
      ],
      suppressed_findings: [
        {
          id: "f-sup-1",
          severity: "low",
          title: "Suppressed duplicate",
          suppressed: true,
          suppression_rule: { id: "r-1", status: "accepted_risk", reason: "Legacy code" },
        },
      ],
    };

    const json = serializeReportJson(raw, { ...DEFAULT_EXPORT_OPTIONS, includeMetadata: false });
    const parsed = JSON.parse(json) as { report_metadata?: { audit_domain?: string } };
    expect(parsed.report_metadata?.audit_domain).toBe("quality");

    const md = filteredReportMarkdown(json);
    expect(md).toContain("Suppressed findings appendix (1)");
    expect(md.match(/Suppressed duplicate/g)?.length ?? 0).toBe(1);
  });

  it("enriches minimal backend JSON reports with suppressed findings, composed attack chains, and PoC artifacts", async () => {
    const user = userEvent.setup();
    vi.spyOn(apiClient, "get").mockResolvedValue({
      data: {
        report_metadata: { task_id: "t-enrich", project_name: "shop", audit_domain: "security" },
        summary: {
          security_score: 52,
          total_findings: 1,
          active_findings_count: 1,
          suppressed_count: 1,
          verified_findings: 1,
          findings_rejected_fp: 0,
        },
        findings: [
          {
            id: "f-active-1",
            severity: "high",
            title: "SQLi in orders",
            issue_domain: "security",
            verification_tier: "tier_a_poc",
            file_path: "app/orders.py",
            line_start: 12,
          },
        ],
      },
    });

    const richTask = task({
      id: "t-enrich",
      name: "Shop Audit",
      audit_domain: "security",
      repo_stats: {
        composed_attack_chains: [
          {
            chain_id: "chain-1",
            title: "SSRF to Admin Takeover",
            composite_severity: "critical",
            chain_confidence: "confirmed",
            primitives: ["ssrf", "auth_bypass"],
            finding_ids: ["f-active-1"],
            shared_assets: [],
            unproven_assumptions: [],
            narrative: "Chained internal call grants admin privileges.",
            steps: [
              {
                step: 1,
                finding_id: "f-active-1",
                primitive: "ssrf",
                severity: "high",
                title: "SQLi in orders",
                file_path: "app/orders.py",
                line_start: 12,
              },
            ],
          },
        ],
      },
    });

    const richFindings = [
      finding({
        id: "f-active-1",
        task_id: "t-enrich",
        title: "SQLi in orders",
        poc_code: "curl -s https://target.example/orders?id=1",
        poc_steps: ["Send crafted id parameter"],
        poc_output: "uid=0(root)",
        expected_observation: "Rows from users table returned",
        verification_artifact: {
          kind: "sandbox_executed",
          not_executed: false,
          format: "curl",
          curl_command: "curl -s https://target.example/orders?id=1",
        },
      }),
      finding({
        id: "f-sup-2",
        task_id: "t-enrich",
        title: "Suppressed low banner",
        severity: "low",
        suppressed: true,
        suppression_rule: {
          id: "rule-2",
          status: "wont_fix",
          reason: "Accepted for internal API",
        },
      }),
    ];

    render(
      <ReportExportDialog open onOpenChange={vi.fn()} task={richTask} findings={richFindings} />,
    );

    await waitFor(() => {
      expect(screen.getByText(/SSRF to Admin Takeover/)).toBeInTheDocument();
    });
    expect(screen.getByText(/curl -s https:\/\/target\.example\/orders\?id=1/)).toBeInTheDocument();
    expect(screen.getByText(/uid=0\(root\)/)).toBeInTheDocument();
    expect(screen.getByText(/Rows from users table returned/)).toBeInTheDocument();
    expect(screen.getAllByText(/Suppressed findings appendix \(1\)/).length).toBeGreaterThanOrEqual(1);

    // Switch to HTML v2 format tab
    const formatGroup = screen.getByRole("group", { name: /Select format/i });
    const htmlBtn = within(formatGroup).getByRole("button", { name: /HTML v2/i });
    await user.click(htmlBtn);
    await waitFor(() => {
      expect(htmlBtn).toHaveAttribute("aria-pressed", "true");
    });
  });

  it("emits CSP meta and blocks protocol-relative URLs and external images in client HTML exports", async () => {
    const user = userEvent.setup();
    vi.spyOn(apiClient, "get").mockResolvedValue({
      data: {
        report_metadata: { task_id: "t-csp", project_name: "csp-proj", audit_domain: "security" },
        summary: { total_findings: 1, security_score: 70 },
        findings: [
          {
            id: "f-csp",
            severity: "high",
            title: "Markdown injection check",
            issue_domain: "security",
            description: [
              "![track](https://attacker.example/pixel.png)",
              "![proto](//attacker.example/proto.png)",
              "[bad](//attacker.example/link)",
              "![inline](data:image/png;base64,AAAA)",
            ].join("\n\n"),
          },
        ],
      },
    });

    const createObjectURL = vi.fn(() => "blob:mock-url");
    const revokeObjectURL = vi.fn();
    Object.defineProperty(URL, "createObjectURL", { value: createObjectURL, configurable: true });
    Object.defineProperty(URL, "revokeObjectURL", { value: revokeObjectURL, configurable: true });

    let capturedBlob: Blob | null = null;
    vi.spyOn(URL, "createObjectURL").mockImplementation((obj: Blob | MediaSource) => {
      if (obj instanceof Blob) capturedBlob = obj;
      return "blob:mock-html";
    });

    render(
      <ReportExportDialog
        open
        onOpenChange={vi.fn()}
        task={task({ id: "t-csp", name: "CSP Test", audit_domain: "security" })}
        findings={[]}
      />,
    );

    // Toggle metadata off so client-side generateHtmlReport path is forced even for HTML
    const optionsToggle = screen.getByRole("button", { name: /Export options|Options/i });
    await user.click(optionsToggle);
    const switches = screen.getAllByRole("switch");
    await user.click(switches[2]); // includeMetadata

    const formatGroup = screen.getByRole("group", { name: /Select format/i });
    await user.click(within(formatGroup).getByRole("button", { name: /HTML v2/i }));
    await user.click(await screen.findByRole("button", { name: /Download HTML/i }));

    await waitFor(() => expect(capturedBlob).not.toBeNull());
    const html = await capturedBlob!.text();
    expect(html).toContain(
      `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:;">`,
    );
    expect(html).not.toContain('src="https://attacker.example/pixel.png"');
    expect(html).not.toContain('src="//attacker.example/proto.png"');
    expect(html).not.toContain('href="//attacker.example/link"');
    expect(html).toContain('src="data:image/png;base64,AAAA"');
  });
});

describe("v33 CodeSyntaxLine prototype-chain safety (w1-fe-4 #3)", () => {
  it("ignores inherited Object.prototype keys in resolveCodeLanguage and tokenizeCodeLine", () => {
    expect(resolveCodeLanguage(undefined, "poc.constructor")).toBe("generic");
    expect(resolveCodeLanguage(undefined, "test.__proto__")).toBe("generic");
    expect(resolveCodeLanguage("toString", undefined)).toBe("generic");
    expect(() => tokenizeCodeLine("const x = 1;", "constructor")).not.toThrow();
    expect(() => tokenizeCodeLine("const x = 1;", "__proto__")).not.toThrow();
  });
});

describe("v33 FindingsPanel PR review race & virtualizer preservation (w1-fe-4 #1, #2)", () => {
  it("discards stale PR review dry-run preview responses and disables Publish when inputs change", async () => {
    const user = userEvent.setup();
    let resolveFirst!: (val: automationApi.PRReviewResponse) => void;
    const firstPromise = new Promise<automationApi.PRReviewResponse>((res) => {
      resolveFirst = res;
    });
    const prSpy = vi.spyOn(automationApi, "runTaskPrReview").mockReturnValueOnce(firstPromise);

    render(
      <FindingsPanel
        findings={[finding({ id: "f-pr-1", task_id: "t-pr-1" })]}
        legacy={false}
        canTriage
        focusId={null}
        refresh={vi.fn()}
        taskId="t-pr-1"
        projectId="proj-1"
      />,
    );

    await user.click(screen.getByRole("button", { name: /PR\/MR Review/i }));
    await user.type(screen.getByLabelText(/Repository/i), "org/repo-a");
    await user.type(screen.getByLabelText(/PR \/ MR #/i), "1");
    await user.click(screen.getByRole("button", { name: /Preview \(Dry Run\)/i }));

    await waitFor(() => expect(prSpy).toHaveBeenCalledTimes(1));

    // Edit repo while first dry-run is in flight
    const repoInput = screen.getByLabelText(/Repository/i);
    await user.clear(repoInput);
    await user.type(repoInput, "org/repo-b");

    await act(async () => {
      resolveFirst({
        provider: "github",
        repo: "org/repo-a",
        pr_number: 1,
        api_base: "https://api.github.com",
        dry_run: true,
        summary_markdown: "STALE PREVIEW FOR REPO-A",
        inline_comments_count: 1,
        requests: [],
        commit_status: "failure",
        posted: false,
      });
    });

    expect(screen.queryByText("STALE PREVIEW FOR REPO-A")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Publish/i })).toBeDisabled();
  });

  it("keeps the expanded finding card and unsaved triage input mounted when virtual list scrolls past it", async () => {
    const user = userEvent.setup();
    const manyFindings = Array.from({ length: 60 }, (_, idx) =>
      finding({
        id: `f-virt-${idx}`,
        task_id: "t-virt",
        title: `Finding Item ${idx}`,
        severity: idx === 0 ? "critical" : "medium",
      }),
    );

    const { container } = render(
      <FindingsPanel
        findings={manyFindings}
        legacy={false}
        canTriage
        focusId={null}
        refresh={vi.fn()}
        taskId="t-virt"
        projectId="proj-virt"
      />,
    );

    const noteInput = screen.getByLabelText(/Triage note|Note/i);
    await user.type(noteInput, "unsaved triage draft");
    expect(noteInput).toHaveValue("unsaved triage draft");

    const scrollEl = container.querySelector(".max-h-\\[75vh\\]") as HTMLDivElement;
    expect(scrollEl).not.toBeNull();
    Object.defineProperty(scrollEl, "clientHeight", { value: 400, configurable: true });
    Object.defineProperty(scrollEl, "scrollTop", { value: 2400, writable: true, configurable: true });

    await act(async () => {
      window.dispatchEvent(new Event("resize"));
      fireEvent.scroll(scrollEl);
    });

    expect(container.querySelector("#finding-f-virt-0")).toBeInTheDocument();
    expect(screen.getByLabelText(/Triage note|Note/i)).toHaveValue("unsaved triage draft");
  });
});

describe("v33 AttackSurfaceDriftPanel baseline_diff.regressed (w1-fe-4 #4)", () => {
  it("reads regressed findings from backend baseline_diff.regressed without duplicating in New", async () => {
    const user = userEvent.setup();
    vi.spyOn(diffAndSarifApi, "getTaskDiff").mockResolvedValue({
      baseline_task_id: "base-1",
      current_task_id: "curr-1",
      summary: {
        baseline_total: 1,
        current_total: 1,
        new_count: 1,
        fixed_count: 0,
        persistent_count: 1,
        by_severity_new: { high: 1 },
        by_severity_fixed: {},
      },
      new_findings: [
        {
          id: "f-reg-1",
          fingerprint: "fp-reg-1",
          title: "Reopened Auth Bypass",
          severity: "high",
          category: "auth_bypass",
          cwe_id: "CWE-287",
          file_path: "app/auth.py",
          line_start: 10,
          line_end: 12,
          status: "open",
          grounding_status: "verified",
          critic_verdict: "accepted",
          code_snippet: null,
        },
      ],
      fixed_findings: [],
      persistent_findings: [],
      baseline_diff: {
        regressed: [
          {
            id: "f-reg-1",
            fingerprint: "fp-reg-1",
            title: "Reopened Auth Bypass",
            severity: "high",
            vulnerability_type: "auth_bypass",
            cwe_id: "CWE-287",
            file_path: "app/auth.py",
            line_start: 10,
            line_end: 12,
            status: "open",
          },
        ],
      },
    } as diffAndSarifApi.TaskDiffResponse);

    render(
      <AttackSurfaceDriftPanel
        projectId="proj-d"
        task={task({ id: "curr-1", project_id: "proj-d" })}
        baselineCandidates={[{ id: "base-1", name: "Baseline 1", status: "completed" }]}
        defaultExpanded
      />,
    );

    await waitFor(() => {
      expect(screen.getByRole("tab", { name: /Regressed.*1/i })).toBeInTheDocument();
    });
    expect(screen.getByRole("tab", { name: /^New\b.*0/i })).toBeInTheDocument();

    await user.click(screen.getByRole("tab", { name: /Regressed.*1/i }));
    expect(await screen.findByText("Reopened Auth Bypass")).toBeInTheDocument();
  });
});

describe("v33 VariantSweepDialog, PocReplayWorkshop & OastProofCard (w1-fe-5 #1, #2, #4, #5)", () => {
  it("disables sibling-project matches when projectId is omitted without is_same_project", async () => {
    const user = userEvent.setup();
    vi.spyOn(interactiveApi, "runVariantSweep").mockResolvedValue({
      pattern_used: "eval($X)",
      engine: "regex_index",
      promoted_count: 0,
      matches: [
        {
          project_id: "proj-sibling",
          project_name: "OtherSvc",
          file_path: "other/app.py",
          line_start: 5,
          line_end: 5,
          snippet: "eval(x)",
          score: 0.9,
        },
      ],
    });
    const expandSpy = vi.spyOn(agentTasksApi, "expandAgentTaskSlices");

    render(
      <VariantSweepDialog
        open
        onOpenChange={vi.fn()}
        taskId="t-no-proj"
        finding={finding({ id: "f-np", task_id: "t-no-proj" })}
        onOpenSource={vi.fn()}
      />,
    );

    await user.click(screen.getByRole("button", { name: /Run Variant Sweep/i }));
    expect(await screen.findByText("OtherSvc")).toBeInTheDocument();
    expect(screen.getByRole("checkbox", { name: /other\/app\.py:5/ })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "other/app.py:5" })).not.toBeInTheDocument();
    expect(expandSpy).not.toHaveBeenCalled();
  });

  it("shows private/SSRF warning for internal URLs and surfaces 403 detail", async () => {
    const user = userEvent.setup();
    vi.spyOn(interactiveApi, "replayFindingPoc").mockRejectedValueOnce(
      new AxiosError("Forbidden", "ERR_BAD_REQUEST", undefined, undefined, {
        status: 403,
        statusText: "Forbidden",
        headers: {},
        config: { headers: new AxiosHeaders() },
        data: { detail: "Private or metadata replay target blocked" },
      }),
    );

    render(
      <PocReplayWorkshop
        open
        onOpenChange={vi.fn()}
        taskId="t-replay"
        finding={finding({ id: "f-rep", task_id: "t-replay" })}
        initialTab="http_target"
      />,
    );

    const urlInput = screen.getByLabelText(/Target URL|目标 URL/i);
    await user.type(urlInput, "http://169.254.169.254/latest/meta-data/");
    expect(screen.getByTestId("http-replay-private-target-warning")).toBeVisible();

    await user.click(screen.getByRole("button", { name: /Send HTTP Replay|发起 HTTP 重放|Run/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Private or metadata replay target blocked",
    );
  });

  it("never renders failed or missing dual_proof_result as green OK", async () => {
    const user = userEvent.setup();
    const packSpy = vi
      .spyOn(interactiveApi, "generateRegressionPack")
      .mockResolvedValueOnce({
        finding_id: "f-dp",
        test_filename: "test_dp.py",
        test_code: "assert True",
        fix_diff: "",
        pr_markdown: "# pack",
        dual_proof_result: { outcome: "FIX_INCOMPLETE", summary: "PoC still triggers" },
      })
      .mockResolvedValueOnce({
        finding_id: "f-dp",
        test_filename: "test_dp.py",
        test_code: "assert True",
        fix_diff: "",
        pr_markdown: "# pack",
        dual_proof_result: { summary: "No outcome returned" },
      });

    render(
      <PocReplayWorkshop
        open
        onOpenChange={vi.fn()}
        taskId="t-dp"
        finding={finding({ id: "f-dp", task_id: "t-dp", verification_tier: "tier_a_poc" })}
        autoGenerateRegressionPack
      />,
    );

    const failBanner = await screen.findByText("FIX_INCOMPLETE");
    expect(failBanner.closest("[data-dual-proof-outcome]")).toHaveClass("text-destructive");
    expect(failBanner.closest("[data-dual-proof-outcome]")).not.toHaveClass("text-emerald-700");

    await user.click(screen.getByRole("button", { name: /Regenerate|Generate|重新生成|生成回归补丁包/i }));
    await waitFor(() => expect(packSpy).toHaveBeenCalledTimes(2));

    const unknownBanner = await screen.findByText("unknown");
    expect(unknownBanner.closest("[data-dual-proof-outcome]")).not.toHaveClass("text-emerald-700");
    expect(screen.queryByText("OK")).not.toBeInTheDocument();
  });

  it("hides tier_a_live_verified badge in OastProofCard when proof.verified is false", () => {
    const { container, rerender } = render(
      <OastProofCard
        proof={{
          verified: false,
          tier: "tier_a_live_verified",
          protocol: "dns",
          protocols: ["dns"],
          token: "tok-1",
          hitCount: 0,
          peer: null,
          events: [],
        }}
      />,
    );
    expect(container.querySelector('[data-v31-oast-tier="tier_a_live_verified"]')).toBeNull();

    rerender(
      <OastProofCard
        proof={{
          verified: true,
          tier: "tier_a_live_verified",
          protocol: "dns",
          protocols: ["dns"],
          token: "tok-1",
          hitCount: 1,
          peer: "1.2.3.4",
          events: [],
        }}
      />,
    );
    expect(container.querySelector('[data-v31-oast-tier="tier_a_live_verified"]')).not.toBeNull();
  });
});

describe("v33 TelemetryHeatmapPanel, SteeringBar & StageVerificationView (w1-fe-6 P1-1..P1-3)", () => {
  it("refetches exactly once on Refresh without entering an infinite loop", async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.spyOn(obsApi, "getTaskTelemetryHeatmap").mockImplementation(async () => ({
      task_id: "t-hm",
      status: "completed",
      tokens_used: 12000,
      tokens_prompt: 8000,
      tokens_completion: 4000,
      tokens_cached: 2000,
      duration_ms: 5000,
      stage_breakdown: [],
      role_breakdown: [],
      slice_heatmap: [],
      slow_tools: [],
      efficiency: {
        tokens_per_active_finding: 6000,
        cache_hit_ratio: 0.25,
        slices_skipped_memory: 0,
        estimated_tokens_saved: 0,
        memory_cache_hits: 0,
        memory_reused_files: 0,
      },
    }));

    render(<TelemetryHeatmapPanel taskId="t-hm" defaultExpanded />);
    await waitFor(() => expect(fetchSpy).toHaveBeenCalledTimes(1));

    await user.click(screen.getByRole("button", { name: /Refresh/i }));
    await waitFor(() => expect(fetchSpy).toHaveBeenCalledTimes(2));

    await new Promise((res) => setTimeout(res, 80));
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });

  it("disables SKIP_ENGINE on standard engineMode and sends explicit engine when skippable", async () => {
    const user = userEvent.setup();
    vi.spyOn(researchApi, "getTaskControlEvents").mockResolvedValue([]);
    const sendSpy = vi.spyOn(researchApi, "sendTaskControl").mockResolvedValue({
      id: "ctrl-1",
      task_id: "t-steer",
      project_id: "proj-steer",
      actor_id: "user-1",
      action: "SKIP_ENGINE",
      status: "pending",
      payload: { engine: "joern" },
      applied_at: null,
      created_at: new Date().toISOString(),
    });

    const { rerender } = render(
      <SteeringBar taskId="t-steer" status="running" engineMode="standard" running canControl />,
    );
    expect(screen.getByRole("button", { name: /Skip engine/i })).toBeDisabled();
    expect(sendSpy).not.toHaveBeenCalled();

    rerender(
      <SteeringBar taskId="t-steer" status="running" engineMode="joern" running canControl />,
    );
    const skipBtn = screen.getByRole("button", { name: /Skip engine/i });
    expect(skipBtn).toBeEnabled();
    await user.click(skipBtn);

    await waitFor(() =>
      expect(sendSpy).toHaveBeenCalledWith("t-steer", { action: "SKIP_ENGINE", engine: "joern" }),
    );
  });

  it("never shows green Booted status when blind_live_reproduction was skipped or had 0 attempts", () => {
    const skippedTask = task({
      id: "t-live-skip",
      repo_stats: {
        blind_live_reproduction: {
          mode: "skipped",
          attempted: 0,
          live_reproduced: 0,
          skipped: 0,
          reason: "Pure static deep analysis for quality domain",
        },
      },
    });
    expect(extractLiveAuthzPanelData(skippedTask)?.stack?.status).toBe("skipped");

    const { container, rerender } = render(
      <StageVerificationView task={skippedTask} findings={[]} onSelectFinding={vi.fn()} />,
    );
    const skippedEl = container.querySelector('[data-live-stack-status="skipped"]');
    expect(skippedEl).not.toBeNull();
    expect(within(skippedEl as HTMLElement).queryByText("Booted")).not.toBeInTheDocument();
    expect(within(skippedEl as HTMLElement).getByText("Pure static deep analysis for quality domain")).toBeVisible();

    const zeroAttemptTask = task({
      id: "t-live-zero",
      repo_stats: {
        blind_live_reproduction: {
          mode: "managed",
          attempted: 0,
          live_reproduced: 0,
          unreproducible_likely_fp: 0,
          env_error: 0,
          error: null,
        },
      },
    });
    rerender(
      <StageVerificationView task={zeroAttemptTask} findings={[]} onSelectFinding={vi.fn()} />,
    );
    expect(container.querySelector('[data-live-stack-status="skipped"]')).not.toBeNull();
    expect(container.querySelector('[data-live-stack-status="booted"]')).toBeNull();

    const bootedTask = task({
      id: "t-live-ok",
      repo_stats: {
        blind_live_reproduction: {
          mode: "managed",
          attempted: 2,
          live_reproduced: 1,
          unreproducible_likely_fp: 1,
          env_error: 0,
          error: null,
        },
      },
    });
    rerender(
      <StageVerificationView task={bootedTask} findings={[]} onSelectFinding={vi.fn()} />,
    );
    const bootedEl = container.querySelector('[data-live-stack-status="booted"]');
    expect(bootedEl).not.toBeNull();
    expect(within(bootedEl as HTMLElement).getByText("Booted")).toBeVisible();
  });
});
