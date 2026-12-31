import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import i18n from "@/i18n";
import enAgent from "@/i18n/locales/en/agent";
import zhAgent from "@/i18n/locales/zh/agent";
import * as agentTasksApi from "@/shared/api/agentTasks";
import { api as databaseApi } from "@/shared/api/database";
import * as interactiveApi from "@/shared/api/interactiveWorkbench";
import * as obsApi from "@/shared/api/observabilityLab";
import type { Project } from "@/shared/types";
import BenchmarkLabPage, { type V31FrontierSuite } from "@/pages/BenchmarkLab";
import AgentAuditPage from "../index";
import { KeyboardShortcutsPopover } from "../components/KeyboardShortcutsPopover";
import { RegressionComparePanel } from "../components/RegressionComparePanel";
import { SourceCodeDrawer, type TaintStepLocation } from "../components/SourceCodeDrawer";
import { useWorkbenchShortcuts } from "../hooks/useWorkbenchShortcuts";
import { finding, task, treeNodes } from "./fixtures";

vi.mock("@/shared/context/AuthContext", () => ({
  useAuth: () => ({ user: { id: "me", role: "member" } }),
}));

vi.mock("@/shared/api/database", () => ({
  api: {
    getProjectById: vi.fn(),
    getProjects: vi.fn(),
  },
}));

const W4B_I18N_KEYS = [
  "sourceDrawerStepProgress",
  "sourceDrawerPrevStep",
  "sourceDrawerNextStep",
  "sourceDrawerRoleSource",
  "sourceDrawerRolePropagator",
  "sourceDrawerRoleGuard",
  "sourceDrawerRoleSink",
  "sourceDrawerDispatchVirtual",
  "sourceDrawerDispatchDi",
  "sourceDrawerDispatchClosure",
  "sourceDrawerSplitCompare",
  "sourceDrawerSingleView",
  "sourceDrawerPaneSource",
  "sourceDrawerPaneSink",
  "sourceDrawerPaneCurrent",
  "sourceDrawerAccessPath",
  "sourceDrawerTaintStepperLabel",
  "sourceDrawerGoToStep",
  "shortcutsButtonLabel",
  "shortcutsTitle",
  "shortcutsNextFinding",
  "shortcutsPrevFinding",
  "shortcutsNextHop",
  "shortcutsPrevHop",
  "shortcutsFocusSearch",
  "shortcutsToggleHelp",
  "shortcutsClose",
] as const;

const W4A_I18N_KEYS = [
  "v31OastProofTitle",
  "v31OastTierVerified",
  "v31OastProtocolLabel",
  "v31OastTokenLabel",
  "v31OastPeerLabel",
  "v31OastHitsLabel",
  "v31SymbolicProofTitle",
  "v31SymbolicStatusSat",
  "v31SymbolicStatusUnsat",
  "v31SymbolicStatusUnknown",
  "v31SymbolicSolverLabel",
  "v31SymbolicSolverZ3",
  "v31SymbolicSolverFallback",
  "v31SymbolicWitnessLabel",
  "v31SymbolicUnsatCoreLabel",
  "v31NativeCrashTitle",
  "v31NativeSanitizerLabel",
  "v31NativeErrorTypeLabel",
  "v31NativeFramesLabel",
  "v31RedosTitle",
  "v31RedosGrowthLabel",
  "v31RedosTimedOutLabel",
  "v31RedosLenPrefix",
  "v31RedosTimeoutShort",
  "v31IndexCacheTitle",
  "v31IndexHitRatio",
  "v31IndexReusedFiles",
  "v31IndexReparsedFiles",
  "v31IndexElapsed",
  "v31FunnelTelemetryTitle",
  "v31IncrementalSummaryTitle",
] as const;

const W4C_COMPARE_I18N_KEYS = [
  "compareButtonLabel",
  "compareDrawerTitle",
  "compareDrawerClose",
  "compareBaselineLabel",
  "compareBaselinePlaceholder",
  "compareManualPlaceholder",
  "compareRunAction",
  "compareRefreshAction",
  "compareLoading",
  "compareLoadFailed",
  "compareSnapshotsTitle",
  "compareNoBaselines",
  "compareEmptySelection",
  "compareEmptyBucket",
  "compareKpiNew",
  "compareKpiFixed",
  "compareKpiPersisted",
  "compareKpiReopened",
  "compareKpiVerifiedPatches",
  "compareKpiReusedSlices",
  "compareImpactedSlicesCaption",
  "compareTabNew",
  "compareTabFixed",
  "compareTabPersisted",
  "compareTabReopened",
  "compareVerifiedPatchBadge",
  "compareInheritedSliceBadge",
  "compareViewFinding",
  "compareOpenSource",
  "compareSnapshotMeta",
  "compareRetry",
  "compareVsBaseline",
] as const;

const W4C_BENCHMARK_I18N_KEYS = [
  "benchmarkV31FrontierTitle",
  "benchmarkV31FrontierSubtitle",
  "benchmarkV31FieldSensitive",
  "benchmarkV31VirtualDispatch",
  "benchmarkV31ClosureTaint",
  "benchmarkV31Z3Compound",
  "benchmarkV31RedosProver",
  "benchmarkV31IncrementalSpeedup",
  "benchmarkV31NegCtrlFp",
  "benchmarkV31SatUnsat",
  "benchmarkV31Speedup",
  "benchmarkV31HitRatio",
  "benchmarkV31Cases",
] as const;

const ALL_V31_I18N_KEYS = [
  ...W4B_I18N_KEYS,
  ...W4A_I18N_KEYS,
  ...W4C_COMPARE_I18N_KEYS,
  ...W4C_BENCHMARK_I18N_KEYS,
] as const;

const sampleProject: Project = {
  id: "proj-v31",
  name: "ShadowLens Demo",
  source_type: "repository",
  is_active: true,
  owner_id: "owner",
  default_branch: "main",
  programming_languages: "[]",
  created_at: "",
  updated_at: "",
  current_user_role: "member",
};

const sampleComparison: agentTasksApi.TaskComparisonResponse = {
  project_id: "proj-v31",
  base_task_id: "task-base-1234",
  target_task_id: "task-curr-5678",
  snapshot_id: "snap-1",
  summary: {
    new_count: 1,
    fixed_count: 1,
    persisted_count: 1,
    reopened_count: 1,
    verified_patch_count: 1,
    reused_slices: 7,
    impacted_slices: 2,
    by_severity: { critical: 1, high: 2, medium: 1 },
    by_cwe: { "CWE-89": 1, "CWE-79": 1 },
  },
  new: [
    {
      fingerprint: "fp-new",
      id: "f-new-1",
      title: "SQLi in order search",
      vulnerability_type: "sql_injection",
      severity: "critical",
      cwe_id: "CWE-89",
      file_path: "app/orders.py",
      line_start: 42,
      verification_tier: "tier_a_live_verified",
      status: "confirmed",
      has_verified_patch: false,
      inherited_from_task_id: null,
    },
  ],
  fixed: [
    {
      fingerprint: "fp-fixed",
      id: "f-fixed-1",
      title: "Reflected XSS in preview",
      vulnerability_type: "xss",
      severity: "high",
      cwe_id: "CWE-79",
      file_path: "app/views.py",
      line_start: 18,
      verification_tier: "tier_a_poc",
      status: "fixed",
      has_verified_patch: true,
      inherited_from_task_id: null,
    },
  ],
  persisted: [
    {
      fingerprint: "fp-persisted",
      id: "f-persisted-1",
      title: "SSRF in webhook tester",
      vulnerability_type: "ssrf",
      severity: "high",
      cwe_id: "CWE-918",
      file_path: "app/webhook.py",
      line_start: 88,
      verification_tier: "tier_b_script",
      status: "needs_review",
      has_verified_patch: false,
      inherited_from_task_id: "task-base-1234",
    },
  ],
  reopened: [
    {
      fingerprint: "fp-reopened",
      id: "f-reopened-1",
      title: "Path traversal in exporter",
      vulnerability_type: "path_traversal",
      severity: "medium",
      cwe_id: "CWE-22",
      file_path: "app/export.py",
      line_start: 64,
      verification_tier: "tier_c_static",
      status: "new",
      has_verified_patch: false,
      inherited_from_task_id: null,
    },
  ],
};

function extractPlaceholders(value: string): string[] {
  return [...value.matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1]).sort();
}

function ShortcutHarness(props: {
  onNextFinding: () => void;
  onPrevFinding: () => void;
  onNextHop: () => void;
  onPrevHop: () => void;
  onFocusSearch: () => void;
  onToggleHelp: () => void;
  onClose: () => void;
}) {
  useWorkbenchShortcuts(props);
  return (
    <div>
      <input type="text" aria-label="plain input" />
      <textarea aria-label="plain textarea" />
      <div contentEditable="true" data-testid="editable-div" />
    </div>
  );
}

beforeEach(async () => {
  await act(() => i18n.changeLanguage("en-US"));
  HTMLElement.prototype.scrollIntoView ??= () => {};
  vi.mocked(databaseApi.getProjectById).mockResolvedValue(sampleProject);
  vi.mocked(databaseApi.getProjects).mockResolvedValue([sampleProject]);
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("v31 RegressionComparePanel", () => {
  it("fetches baseline metadata and comparison, renders KPIs, switches lifecycle tabs, and invokes jump callbacks", async () => {
    const user = userEvent.setup();
    vi.spyOn(agentTasksApi, "getAgentTasks").mockResolvedValue([
      task({ id: "task-curr-5678", name: "Current Run" }),
      task({ id: "task-base-1234", name: "Baseline Run", commit_sha: "abc1234567" }),
    ]);
    vi.spyOn(agentTasksApi, "listProjectRegressions").mockResolvedValue({
      project_id: "proj-v31",
      total: 1,
      items: [
        {
          id: "snap-1",
          base_task_id: "task-base-1234",
          target_task_id: "task-curr-5678",
          new_count: 1,
          fixed_count: 1,
          persisted_count: 1,
          reopened_count: 1,
          verified_patch_count: 1,
          summary: {},
          created_at: "2026-12-31T04:00:00Z",
        },
      ],
    });
    const compareSpy = vi
      .spyOn(agentTasksApi, "compareAgentTasks")
      .mockResolvedValue(sampleComparison);

    const onSelectFinding = vi.fn();
    const onOpenSource = vi.fn();

    const { container } = render(
      <RegressionComparePanel
        taskId="task-curr-5678"
        projectId="proj-v31"
        onSelectFinding={onSelectFinding}
        onOpenSource={onOpenSource}
      />,
    );

    await waitFor(() =>
      expect(compareSpy).toHaveBeenCalledWith(
        "task-curr-5678",
        "task-base-1234",
        expect.any(AbortSignal),
      ),
    );

    await waitFor(() =>
      expect(container.querySelector('[data-regression-kpi="new"]')).toHaveTextContent("1"),
    );
    expect(container.querySelector('[data-regression-kpi="fixed"]')).toHaveTextContent("1");
    expect(container.querySelector('[data-regression-kpi="persisted"]')).toHaveTextContent("1");
    expect(container.querySelector('[data-regression-kpi="reopened"]')).toHaveTextContent("1");
    expect(container.querySelector('[data-regression-kpi="verified_patches"]')).toHaveTextContent("1");
    expect(container.querySelector('[data-regression-kpi="reused_slices"]')).toHaveTextContent("7");
    expect(container.querySelector('[data-regression-kpi="reused_slices"]')).toHaveTextContent(
      "2 impacted",
    );

    // Default bucket = new
    expect(screen.getByText("SQLi in order search")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Open app/orders.py:42" }));
    expect(onOpenSource).toHaveBeenCalledWith({
      filePath: "app/orders.py",
      lineStart: 42,
      lineEnd: 42,
    });
    await user.click(screen.getByRole("button", { name: "View finding" }));
    expect(onSelectFinding).toHaveBeenCalledWith("f-new-1");

    // Fixed tab shows verified-patch badge
    await user.click(screen.getByRole("tab", { name: /Fixed/i }));
    expect(screen.getByText("Reflected XSS in preview")).toBeInTheDocument();
    expect(container.querySelector("[data-verified-patch-badge]")).toHaveTextContent(
      "Verified Patch",
    );

    // Persisted tab shows inherited-slice badge
    await user.click(screen.getByRole("tab", { name: /Persisted/i }));
    expect(screen.getByText("SSRF in webhook tester")).toBeInTheDocument();
    expect(container.querySelector('[data-inherited-slice-badge="task-base-1234"]')).toBeInTheDocument();

    // Reopened tab
    await user.click(screen.getByRole("tab", { name: /Reopened/i }));
    expect(screen.getByText("Path traversal in exporter")).toBeInTheDocument();
  });

  it("supports manual baseline ID fallback, empty state, and error retry", async () => {
    const user = userEvent.setup();
    vi.spyOn(agentTasksApi, "getAgentTasks").mockResolvedValue([]);
    vi.spyOn(agentTasksApi, "listProjectRegressions").mockResolvedValue({
      project_id: "proj-v31",
      items: [],
      total: 0,
    });
    const compareSpy = vi
      .spyOn(agentTasksApi, "compareAgentTasks")
      .mockRejectedValueOnce(new Error("Baseline snapshot unavailable"))
      .mockResolvedValueOnce({ ...sampleComparison, base_task_id: "manual-base-99" });

    render(<RegressionComparePanel taskId="task-curr-5678" projectId="proj-v31" />);

    expect(
      await screen.findByText(/No earlier tasks found for this project/i),
    ).toBeInTheDocument();

    const input = screen.getByLabelText("Or paste baseline task ID");
    await user.type(input, "manual-base-99");
    await user.click(screen.getByRole("button", { name: "Compare" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("Baseline snapshot unavailable");
    await user.click(screen.getByRole("button", { name: "Retry" }));

    await waitFor(() => expect(compareSpy).toHaveBeenCalledTimes(2));
    expect(await screen.findByText("SQLi in order search")).toBeInTheDocument();
  });
});

describe("v31 useWorkbenchShortcuts & KeyboardShortcutsPopover", () => {
  it("dispatches all 7 shortcuts, ignores editable/modifier/composing events, and keeps Escape active", () => {
    const handlers = {
      onNextFinding: vi.fn(),
      onPrevFinding: vi.fn(),
      onNextHop: vi.fn(),
      onPrevHop: vi.fn(),
      onFocusSearch: vi.fn(),
      onToggleHelp: vi.fn(),
      onClose: vi.fn(),
    };
    render(<ShortcutHarness {...handlers} />);

    fireEvent.keyDown(window, { key: "j" });
    fireEvent.keyDown(window, { key: "k" });
    fireEvent.keyDown(window, { key: "n" });
    fireEvent.keyDown(window, { key: "p" });
    fireEvent.keyDown(window, { key: "/" });
    fireEvent.keyDown(window, { key: "?" });
    fireEvent.keyDown(window, { key: "Escape" });

    expect(handlers.onNextFinding).toHaveBeenCalledTimes(1);
    expect(handlers.onPrevFinding).toHaveBeenCalledTimes(1);
    expect(handlers.onNextHop).toHaveBeenCalledTimes(1);
    expect(handlers.onPrevHop).toHaveBeenCalledTimes(1);
    expect(handlers.onFocusSearch).toHaveBeenCalledTimes(1);
    expect(handlers.onToggleHelp).toHaveBeenCalledTimes(1);
    expect(handlers.onClose).toHaveBeenCalledTimes(1);

    // Editable fields & modifiers & IME composing must NOT fire single-key shortcuts
    const input = screen.getByLabelText("plain input");
    const textarea = screen.getByLabelText("plain textarea");
    const editable = screen.getByTestId("editable-div");

    fireEvent.keyDown(input, { key: "j" });
    fireEvent.keyDown(textarea, { key: "k" });
    fireEvent.keyDown(editable, { key: "/" });
    fireEvent.keyDown(window, { key: "j", ctrlKey: true });
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    fireEvent.keyDown(window, { key: "n", altKey: true });
    fireEvent.keyDown(window, { key: "p", isComposing: true });

    expect(handlers.onNextFinding).toHaveBeenCalledTimes(1);
    expect(handlers.onPrevFinding).toHaveBeenCalledTimes(1);
    expect(handlers.onNextHop).toHaveBeenCalledTimes(1);
    expect(handlers.onPrevHop).toHaveBeenCalledTimes(1);
    expect(handlers.onFocusSearch).toHaveBeenCalledTimes(1);

    // Escape still closes even from an input field
    fireEvent.keyDown(input, { key: "Escape" });
    expect(handlers.onClose).toHaveBeenCalledTimes(2);
  });

  it("renders all 7 shortcut badges in KeyboardShortcutsPopover", async () => {
    const user = userEvent.setup();
    render(<KeyboardShortcutsPopover />);

    await user.click(screen.getByRole("button", { name: "Workbench Shortcuts" }));
    const popover = await screen.findByRole("region", { name: "Workbench Shortcuts" });
    for (const label of [
      "Next finding",
      "Previous finding",
      "Next taint hop",
      "Previous taint hop",
      "Focus search",
      "Toggle shortcuts help",
      "Close drawer or popover",
    ]) {
      expect(within(popover).getByText(label)).toBeInTheDocument();
    }
    for (const kbd of ["j", "k", "n", "p", "/", "?", "Esc"]) {
      expect(within(popover).getByText(kbd)).toBeInTheDocument();
    }
  });
});

describe("v31 SourceCodeDrawer taint-hop stepping & dual-file compare", () => {
  it("steps across files, shows dispatch/access_path metadata, and toggles split dual-file compare", async () => {
    const user = userEvent.setup();
    const steps: TaintStepLocation[] = [
      {
        file: "src/controller.py",
        line: 12,
        symbol: "handle_req",
        role: "source",
        access_path: "req.body.user.query",
      },
      {
        file: "src/service.py",
        line: 44,
        symbol: "dispatch_search",
        role: "propagator",
        dispatch_kind: "virtual_dispatch",
        access_path: "ctx.query",
      },
      {
        file: "src/repo.py",
        line: 91,
        symbol: "run_sql",
        role: "sink",
      },
    ];

    const fetchSpy = vi
      .spyOn(interactiveApi, "fetchTaskSourceFile")
      .mockImplementation(async (_taskId, filePath, start = 1) => ({
        file_path: filePath,
        language: "python",
        total_lines: 120,
        start_line: start,
        end_line: start + 2,
        lines: [
          { line_no: start, text: `# ${filePath}:${start}`, highlighted: true },
          { line_no: start + 1, text: "def fn(x):", highlighted: false },
        ],
        finding_refs: [],
      }));

    const onActiveStepChange = vi.fn();

    render(
      <SourceCodeDrawer
        taskId="task-v31"
        target={{ filePath: "src/controller.py", lineStart: 12, lineEnd: 12 }}
        onClose={vi.fn()}
        taintSteps={steps}
        onActiveStepChange={onActiveStepChange}
      />,
    );

    const dialog = await screen.findByRole("dialog", { name: "Source Preview" });
    expect(within(dialog).getByText("Step 1/3")).toBeInTheDocument();
    expect(within(dialog).getByText("Source")).toBeInTheDocument();
    expect(within(dialog).getByText("req.body.user.query")).toBeInTheDocument();
    await waitFor(() =>
      expect(fetchSpy).toHaveBeenCalledWith(
        "task-v31",
        "src/controller.py",
        expect.any(Number),
        expect.any(Number),
        expect.any(AbortSignal),
      ),
    );

    // Next -> step 2 (virtual_dispatch)
    await user.click(within(dialog).getByRole("button", { name: "Next" }));
    expect(onActiveStepChange).toHaveBeenCalledWith(1);
    expect(within(dialog).getByText("Step 2/3")).toBeInTheDocument();
    expect(within(dialog).getByText("Virtual Dispatch")).toBeInTheDocument();
    await waitFor(() =>
      expect(fetchSpy).toHaveBeenCalledWith(
        "task-v31",
        "src/service.py",
        expect.any(Number),
        expect.any(Number),
        expect.any(AbortSignal),
      ),
    );

    // Enable Split Compare -> renders Source / Caller and Sink / Callee panes side-by-side
    await user.click(within(dialog).getByRole("button", { name: "Split Compare" }));
    expect(within(dialog).getByText("Source / Caller")).toBeInTheDocument();
    expect(within(dialog).getByText("Current Hop")).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Single View" })).toBeInTheDocument();

    // Jump straight to Sink via hop chip 3
    await user.click(within(dialog).getByRole("button", { name: /Jump to step 3: repo\.py:91/i }));
    expect(onActiveStepChange).toHaveBeenCalledWith(2);
    expect(within(dialog).getByText("Step 3/3")).toBeInTheDocument();
    expect(within(dialog).getByText("Sink / Callee")).toBeInTheDocument();
  });
});

describe("v31 BenchmarkLab frontier suite cards", () => {
  function baseRun(v31Frontier?: V31FrontierSuite | null): obsApi.OfflineBenchmarkRun {
    return {
      run_id: "run-v31-1",
      created_at: "2026-12-31T04:00:00Z",
      status: "passed",
      duration_ms: 1200,
      call_chain: {
        total_cases: 25,
        vulnerable_cases: 15,
        negative_controls: 10,
        tp: 15,
        fn: 0,
        tn: 10,
        fp: 0,
        recall: 1,
        precision: 1,
        guard_precision: 1,
        runtime_seconds: 1.2,
        per_language: {},
        failed_cases: [],
      },
      smoke_checks: [],
      summary: { passed_checks: 25, total_checks: 25, smoke_passed: 0, smoke_total: 0, all_passed: true },
      ...(v31Frontier !== undefined ? { v31_frontier: v31Frontier } : {}),
    } as obsApi.OfflineBenchmarkRun;
  }

  it("renders all 6 v31_frontier cards when present and omits the section when absent", async () => {
    vi.spyOn(obsApi, "getBenchmarkComparison").mockResolvedValue({
      groups: [],
      total_tasks_analyzed: 0,
    });
    const runsSpy = vi.spyOn(obsApi, "getBenchmarkLabRuns").mockResolvedValueOnce({
      running: false,
      runs: [
        baseRun({
          passed: true,
          field_sensitive_taint: { passed: true, recall: 1, neg_control_fp_rate: 0, cases_passed: 8, cases_total: 8 },
          virtual_dispatch_di: { passed: true, recall: 0.95, precision: 1, cases_passed: 6, cases_total: 6 },
          closure_taint: { passed: true, recall: 1, cases_passed: 4, cases_total: 4 },
          z3_compound_proof: { passed: true, sat_proven: 5, unsat_proven: 5 },
          redos_timing_prover: { passed: true, recall: 1, elapsed_ms: 420 },
          incremental_index_speedup: { passed: true, speedup: 4.8, hit_ratio: 0.875 },
        }),
      ],
    });

    const { container, unmount } = render(<BenchmarkLabPage />);

    const section = await waitFor(() => {
      const el = container.querySelector("[data-v31-frontier]");
      expect(el).toBeInTheDocument();
      return el as HTMLElement;
    });

    expect(section.querySelectorAll("[data-v31-frontier-card]")).toHaveLength(6);
    expect(within(section).getByText("Field-Sensitive Taint + Sibling Neg Control")).toBeInTheDocument();
    expect(within(section).getByText("Virtual Dispatch / DI")).toBeInTheDocument();
    expect(within(section).getByText("Closure Taint")).toBeInTheDocument();
    expect(within(section).getByText("Z3 Compound Bypass & Unsat Proof")).toBeInTheDocument();
    expect(within(section).getByText("ReDoS Timing Prover")).toBeInTheDocument();
    expect(within(section).getByText("Incremental CodeIndex Speedup")).toBeInTheDocument();
    expect(within(section).getByText("SAT 5 / UNSAT 5")).toBeInTheDocument();
    expect(within(section).getByText("4.8×")).toBeInTheDocument();
    expect(within(section).getByText("87.5%")).toBeInTheDocument();
    unmount();

    // Older payload without v31_frontier gracefully omits the section
    runsSpy.mockResolvedValueOnce({
      running: false,
      runs: [baseRun()],
    });
    const legacyView = render(<BenchmarkLabPage />);
    await waitFor(() => expect(legacyView.getAllByText("PASS").length).toBeGreaterThan(0));
    expect(legacyView.container.querySelector("[data-v31-frontier]")).toBeNull();
  });
});

describe("v31 AgentAudit workbench lazy compare & shortcuts integration", () => {
  it("opens lazy RegressionComparePanel via toolbar button, toggles shortcuts help with ?, and closes via Escape", async () => {
    const user = userEvent.setup();
    vi.spyOn(agentTasksApi, "getAgentTask").mockResolvedValue(task({ id: "task-curr-5678", project_id: "proj-v31" }));
    vi.spyOn(agentTasksApi, "getAgentFindings").mockResolvedValue([
      finding({ id: "f-1", title: "First finding", critic_verdict: "accepted" }),
    ]);
    vi.spyOn(agentTasksApi, "getAgentTree").mockResolvedValue({
      task_id: "task-curr-5678",
      root_agent_id: "orch",
      total_agents: 1,
      running_agents: 0,
      completed_agents: 1,
      failed_agents: 0,
      total_findings: 1,
      nodes: treeNodes([{ agent_id: "orch", agent_name: "Orchestrator", role: "orchestrator" }]),
    });
    vi.spyOn(agentTasksApi, "getAgentSlices").mockResolvedValue([]);
    vi.spyOn(agentTasksApi, "getAgentSignals").mockResolvedValue([]);
    vi.spyOn(agentTasksApi, "getAgentBlackboard").mockResolvedValue([]);
    vi.spyOn(agentTasksApi, "getAgentEvents").mockResolvedValue([]);
    vi.spyOn(agentTasksApi, "listAgentEvents").mockResolvedValue([]);
    vi.spyOn(agentTasksApi, "streamAgentEvents").mockImplementation(async function* (_id, _after, signal, onOpen) {
      onOpen?.();
      await new Promise((resolve) => signal?.addEventListener("abort", resolve, { once: true }));
    });
    vi.spyOn(agentTasksApi, "getAgentTasks").mockResolvedValue([
      task({ id: "task-base-1234", name: "Base" }),
    ]);
    vi.spyOn(agentTasksApi, "listProjectRegressions").mockResolvedValue({
      project_id: "proj-v31",
      items: [],
      total: 0,
    });
    vi.spyOn(agentTasksApi, "compareAgentTasks").mockResolvedValue(sampleComparison);

    render(
      <MemoryRouter
        initialEntries={["/agent-audit/task-curr-5678?view=debug"]}
        future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
      >
        <Routes>
          <Route path="/agent-audit/:taskId" element={<AgentAuditPage />} />
        </Routes>
      </MemoryRouter>,
    );

    const compareBtn = await screen.findByRole("button", { name: "Compare" });
    await user.click(compareBtn);

    const dialog = await screen.findByRole("dialog", { name: "Regression Compare Workbench" });
    expect(await within(dialog).findByText("SQLi in order search")).toBeInTheDocument();

    // Open shortcuts popover with ?
    fireEvent.keyDown(window, { key: "?" });
    expect(await screen.findByRole("region", { name: "Workbench Shortcuts" })).toBeInTheDocument();

    // First Escape closes shortcuts popover only
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("region", { name: "Workbench Shortcuts" })).toBeNull());
    expect(screen.getByRole("dialog", { name: "Regression Compare Workbench" })).toBeInTheDocument();

    // Second Escape closes compare drawer
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Regression Compare Workbench" })).toBeNull());
  });
});

describe("v31 EN/ZH i18n key & placeholder parity", () => {
  it("has 100% key and placeholder parity across all v31 keys and full agent locale dictionaries", () => {
    const enRecord = enAgent as Record<string, string>;
    const zhRecord = zhAgent as Record<string, string>;

    for (const key of ALL_V31_I18N_KEYS) {
      expect(typeof enRecord[key], `missing EN key ${key}`).toBe("string");
      expect(typeof zhRecord[key], `missing ZH key ${key}`).toBe("string");
      expect(enRecord[key].trim().length, `empty EN key ${key}`).toBeGreaterThan(0);
      expect(zhRecord[key].trim().length, `empty ZH key ${key}`).toBeGreaterThan(0);
      expect(extractPlaceholders(zhRecord[key]), `placeholder mismatch for ${key}`).toEqual(
        extractPlaceholders(enRecord[key]),
      );
    }

    expect(Object.keys(zhRecord).sort()).toEqual(Object.keys(enRecord).sort());
  });
});
