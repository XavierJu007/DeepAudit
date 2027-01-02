import { act, cleanup, fireEvent, render, renderHook, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { toast } from "sonner";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import { useSshKeyState } from "@/components/system/system-config/useSshKeyState";
import { useReportExport } from "@/pages/AgentAudit/components/report-export/useReportExport";
import { StageReportingView } from "@/pages/AgentAudit/components/stage-views/StageReportingView";
import { VerificationPacketCard } from "@/pages/AgentAudit/components/VerificationPacketCard";
import { finding as makeFinding, task as makeTask } from "@/pages/AgentAudit/__tests__/fixtures";
import BenchmarkLabPage from "@/pages/BenchmarkLab";
import { useProjectDetailIssues } from "@/pages/project-detail/hooks/projectDetailIssuesHook";
import { useEditProjectDialog } from "@/pages/projects-page/useEditProjectDialog";
import * as agentTasksApi from "@/shared/api/agentTasks";
import { api as databaseApi } from "@/shared/api/database";
import * as obsApi from "@/shared/api/observabilityLab";
import { apiClient } from "@/shared/api/serverClient";
import * as sshKeysApi from "@/shared/api/sshKeys";
import type { AuditTask, Project } from "@/shared/types";
import * as zipStorage from "@/shared/utils/zipStorage";

const originalClipboardDescriptor = Object.getOwnPropertyDescriptor(navigator, "clipboard");

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeProject(overrides: Partial<Project> = {}): Project {
  return {
    id: "proj-1",
    name: "Project 1",
    source_type: "zip",
    default_branch: "main",
    programming_languages: "[]",
    owner_id: "user-1",
    is_active: true,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    ...overrides,
  };
}

function makeBenchmarkRun(
  runId: string,
  suite: obsApi.BenchmarkSuite = "offline",
  overrides: Partial<obsApi.OfflineBenchmarkRun> = {},
): obsApi.OfflineBenchmarkRun {
  return {
    run_id: runId,
    created_at: "2026-01-01T00:00:00Z",
    suite,
    status: "passed",
    duration_ms: 1200,
    call_chain: {
      total_cases: 10,
      vulnerable_cases: 5,
      negative_controls: 5,
      tp: 5,
      fn: 0,
      tn: 5,
      fp: 0,
      recall: 1,
      precision: 1,
      guard_precision: 1,
      runtime_seconds: 1.2,
      per_language: {},
      failed_cases: [],
    },
    smoke_checks: [],
    summary: {
      passed_checks: 10,
      total_checks: 10,
      smoke_passed: 0,
      smoke_total: 0,
      all_passed: true,
    },
    ...overrides,
  };
}

function makeComparison(model: string): obsApi.BenchmarkComparisonResponse {
  return {
    total_tasks_analyzed: 1,
    groups: [
      {
        model,
        prompt_template_name: "default",
        audit_profile: "standard",
        engine_mode: "standard",
        runs_count: 1,
        completed_count: 1,
        active_findings: 2,
        rejected_fp_count: 1,
        fp_reject_rate: 0.33,
        dynamic_verified_count: 1,
        dynamic_proof_rate: 0.5,
        total_tokens: 1000,
        tokens_per_finding: 500,
        avg_duration_ms: 5000,
        memory_skipped_slices: 0,
      },
    ],
  };
}

describe("w8-rev-6 frontend fixes (F1-F8)", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("en");
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    if (originalClipboardDescriptor) {
      Object.defineProperty(navigator, "clipboard", originalClipboardDescriptor);
    } else {
      Reflect.deleteProperty(navigator, "clipboard");
    }
  });

  it("F1: resets loadingIssues on project switch and on empty completed tasks", async () => {
    const firstFetch = createDeferred<{ data: agentTasksApi.AgentFinding[] }>();
    vi.spyOn(apiClient, "get").mockImplementation(() => firstFetch.promise as Promise<never>);

    const completedTask = makeTask({ id: "task-a", project_id: "proj-a", status: "completed" });
    const runningTask = makeTask({ id: "task-run", project_id: "proj-a", status: "running" });

    const { result, rerender } = renderHook(
      (props: {
        id: string;
        tasksProjectId: string;
        auditTasks: AuditTask[];
        agentTasks: agentTasksApi.AgentTask[];
      }) =>
        useProjectDetailIssues({
          ...props,
          activeTab: "issues",
        }),
      {
        initialProps: {
          id: "proj-a",
          tasksProjectId: "proj-a",
          auditTasks: [],
          agentTasks: [completedTask],
        },
      },
    );

    await waitFor(() => {
      expect(result.current.loadingIssues).toBe(true);
    });

    // Empty-tasks early return while staying on the same project id
    rerender({
      id: "proj-a",
      tasksProjectId: "proj-a",
      auditTasks: [],
      agentTasks: [runningTask],
    });
    await waitFor(() => {
      expect(result.current.loadingIssues).toBe(false);
    });

    // Switch to project B with zero tasks while project A's request is still pending
    rerender({
      id: "proj-a",
      tasksProjectId: "proj-a",
      auditTasks: [],
      agentTasks: [completedTask],
    });
    await waitFor(() => {
      expect(result.current.loadingIssues).toBe(true);
    });

    rerender({
      id: "proj-b",
      tasksProjectId: "proj-b",
      auditTasks: [],
      agentTasks: [],
    });
    await waitFor(() => {
      expect(result.current.loadingIssues).toBe(false);
    });

    firstFetch.resolve({ data: [] });
  });

  it("F2: ignores stale handleStatusChange reload after switching projects", async () => {
    const patchDeferred = createDeferred<agentTasksApi.AgentFinding>();
    const projBFetch = createDeferred<{ data: agentTasksApi.AgentFinding[] }>();
    let projBSignal: AbortSignal | undefined;
    let taskAFetchCount = 0;

    vi.spyOn(toast, "success").mockImplementation(() => "");
    vi.spyOn(agentTasksApi, "updateAgentFinding").mockReturnValue(patchDeferred.promise);
    vi.spyOn(apiClient, "get").mockImplementation((url, config) => {
      if (url === "/agent-tasks/task-a/findings") {
        taskAFetchCount += 1;
        return Promise.resolve({
          data: [makeFinding({ id: "fa-1", task_id: "task-a", title: "Project A Finding" })],
        }) as Promise<never>;
      }
      if (url === "/agent-tasks/task-b/findings") {
        projBSignal = config?.signal as AbortSignal | undefined;
        return projBFetch.promise as Promise<never>;
      }
      return Promise.resolve({ data: [] }) as Promise<never>;
    });

    const taskA = makeTask({ id: "task-a", project_id: "proj-a", status: "completed" });
    const taskB = makeTask({ id: "task-b", project_id: "proj-b", status: "completed" });

    const emptyAuditTasks: AuditTask[] = [];
    const { result, rerender } = renderHook(
      (props: {
        id: string;
        tasksProjectId: string;
        agentTasks: agentTasksApi.AgentTask[];
      }) =>
        useProjectDetailIssues({
          ...props,
          auditTasks: emptyAuditTasks,
          activeTab: "issues",
        }),
      {
        initialProps: {
          id: "proj-a",
          tasksProjectId: "proj-a",
          agentTasks: [taskA],
        },
      },
    );

    await waitFor(() => {
      expect(result.current.latestProblems).toHaveLength(1);
    });
    expect(result.current.latestProblems[0].title).toBe("Project A Finding");
    const problemA = result.current.latestProblems[0];

    let statusPromise!: Promise<void>;
    act(() => {
      statusPromise = result.current.handleStatusChange(problemA, "fixed");
    });

    rerender({
      id: "proj-b",
      tasksProjectId: "proj-b",
      agentTasks: [taskB],
    });

    await waitFor(() => {
      expect(projBSignal).toBeDefined();
    });

    await act(async () => {
      patchDeferred.resolve(makeFinding({ id: "fa-1", task_id: "task-a", status: "fixed" }));
      await statusPromise;
    });

    expect(projBSignal?.aborted).toBe(false);
    expect(taskAFetchCount).toBe(1);

    await act(async () => {
      projBFetch.resolve({
        data: [makeFinding({ id: "fb-1", task_id: "task-b", title: "Project B Finding" })],
      });
    });

    await waitFor(() => {
      expect(result.current.latestProblems).toHaveLength(1);
    });
    expect(result.current.latestProblems[0].title).toBe("Project B Finding");
  });

  it("F3: ignores stale getZipFileInfo responses on rapid switch, close, and repo switch", async () => {
    const zipA = createDeferred<zipStorage.ZipFileMeta | null>();
    const zipB = createDeferred<zipStorage.ZipFileMeta | null>();
    const zipC = createDeferred<zipStorage.ZipFileMeta | null>();
    const zipD = createDeferred<zipStorage.ZipFileMeta | null>();
    const map = new Map([
      ["zip-a", zipA.promise],
      ["zip-b", zipB.promise],
      ["zip-c", zipC.promise],
      ["zip-d", zipD.promise],
    ]);
    vi.spyOn(zipStorage, "getZipFileInfo").mockImplementation(
      (projectId) =>
        (map.get(projectId) ?? Promise.resolve(null)) as Promise<zipStorage.ZipFileMeta>,
    );

    const { result } = renderHook(() =>
      useEditProjectDialog({ id: "user-1", role: "admin" }, vi.fn()),
    );

    act(() => {
      void result.current.openEditDialog(makeProject({ id: "zip-a", name: "Zip A" }));
      void result.current.openEditDialog(makeProject({ id: "zip-b", name: "Zip B" }));
    });

    await act(async () => {
      zipB.resolve({ has_file: true, original_filename: "b.zip" });
    });
    expect(result.current.editZipInfo?.original_filename).toBe("b.zip");
    expect(result.current.loadingEditZipInfo).toBe(false);

    await act(async () => {
      zipA.resolve({ has_file: true, original_filename: "a.zip" });
    });
    expect(result.current.editZipInfo?.original_filename).toBe("b.zip");

    // Closing bumps request id and clears loading + zip info
    act(() => {
      void result.current.openEditDialog(makeProject({ id: "zip-c", name: "Zip C" }));
    });
    expect(result.current.loadingEditZipInfo).toBe(true);
    act(() => {
      result.current.onOpenChange(false);
    });
    expect(result.current.loadingEditZipInfo).toBe(false);
    expect(result.current.editZipInfo).toBeNull();
    await act(async () => {
      zipC.resolve({ has_file: true, original_filename: "c.zip" });
    });
    expect(result.current.editZipInfo).toBeNull();

    // Switching from ZIP project to repository project resets loading flag
    act(() => {
      void result.current.openEditDialog(makeProject({ id: "zip-d", name: "Zip D" }));
    });
    expect(result.current.loadingEditZipInfo).toBe(true);
    act(() => {
      void result.current.openEditDialog(
        makeProject({ id: "repo-e", name: "Repo E", source_type: "repository" }),
      );
    });
    expect(result.current.loadingEditZipInfo).toBe(false);
    await act(async () => {
      zipD.resolve({ has_file: true, original_filename: "d.zip" });
    });
    expect(result.current.editZipInfo).toBeNull();
  });

  it("F4: ignores stale BenchmarkLab runs, comparisons, and cross-suite benchmark completions", async () => {
    const user = userEvent.setup();
    const runsOffline = createDeferred<obsApi.BenchmarkLabRunsResponse>();
    const runsV14 = createDeferred<obsApi.BenchmarkLabRunsResponse>();
    const cmpAll = createDeferred<obsApi.BenchmarkComparisonResponse>();
    const cmpProj1 = createDeferred<obsApi.BenchmarkComparisonResponse>();
    const runOfflineDeferred = createDeferred<obsApi.OfflineBenchmarkRun>();

    vi.spyOn(toast, "success").mockImplementation(() => "");
    vi.spyOn(databaseApi, "getProjects").mockResolvedValue([makeProject({ id: "proj-1", name: "Alpha" })]);
    vi.spyOn(obsApi, "getBenchmarkLabRuns").mockImplementation((_limit, suite) => {
      if (suite === "v14_cve_corpus") return runsV14.promise;
      return runsOffline.promise;
    });
    vi.spyOn(obsApi, "getBenchmarkComparison").mockImplementation((params) => {
      if (params?.project_id === "proj-1") return cmpProj1.promise;
      return cmpAll.promise;
    });
    vi.spyOn(obsApi, "runOfflineBenchmark").mockReturnValue(runOfflineDeferred.promise);

    render(<BenchmarkLabPage />);

    // Start offline run while initial offline load is still pending
    await user.click(screen.getByRole("button", { name: i18n.t("agent:benchmarkRunOfflineBtn") }));

    // Switch suite to v14_cve_corpus
    await user.click(screen.getByRole("button", { name: i18n.t("agent:benchmarkSuiteV14") }));

    await act(async () => {
      runsV14.resolve({
        runs: [
          makeBenchmarkRun("run-v14-fresh", "v14_cve_corpus", {
            call_chain: { ...makeBenchmarkRun("x").call_chain, tp: 7, fn: 0, fp: 0 },
          }),
        ],
        running: false,
      });
    });
    await waitFor(() => {
      expect(screen.getByText("TP 7 / FN 0")).toBeInTheDocument();
    });

    // Resolve stale offline load and stale offline run completion; neither should overwrite v14
    await act(async () => {
      runsOffline.resolve({
        runs: [
          makeBenchmarkRun("run-offline-stale", "offline", {
            call_chain: { ...makeBenchmarkRun("x").call_chain, tp: 2, fn: 3, fp: 1 },
          }),
        ],
        running: false,
      });
      runOfflineDeferred.resolve(
        makeBenchmarkRun("run-offline-completed", "offline", {
          call_chain: { ...makeBenchmarkRun("x").call_chain, tp: 9, fn: 0, fp: 0 },
        }),
      );
    });
    expect(screen.getByText("TP 7 / FN 0")).toBeInTheDocument();
    expect(screen.queryByText("TP 2 / FN 3")).not.toBeInTheDocument();
    expect(screen.queryByText("TP 9 / FN 0")).not.toBeInTheDocument();

    // Switch to comparison tab and test stale comparison response guard
    await user.click(screen.getByRole("tab", { name: i18n.t("agent:benchmarkTabCompare") }));
    const projectSelect = screen.getByRole("combobox", {
      name: i18n.t("agent:benchmarkFilterProject"),
    });
    await user.click(projectSelect);
    await user.click(await screen.findByRole("option", { name: "Alpha" }));

    await act(async () => {
      cmpProj1.resolve(makeComparison("model-fresh-alpha"));
    });
    await waitFor(() => {
      expect(screen.getByText("model-fresh-alpha")).toBeInTheDocument();
    });

    await act(async () => {
      cmpAll.resolve(makeComparison("model-stale-all"));
    });
    expect(screen.getByText("model-fresh-alpha")).toBeInTheDocument();
    expect(screen.queryByText("model-stale-all")).not.toBeInTheDocument();
  });

  it("F5: remounts AttackSurfaceDriftPanel when task.id changes in StageReportingView", async () => {
    const user = userEvent.setup();
    vi.spyOn(agentTasksApi, "getAgentTasks").mockImplementation(async () => [
      makeTask({ id: "baseline-from-task-a", name: "Baseline A", project_id: "proj-a" }),
    ]);

    const { rerender } = render(
      <StageReportingView
        task={makeTask({ id: "task-a", project_id: "proj-a" })}
        findings={[]}
        legacy={false}
        canTriage={false}
        focusId={null}
        refreshFindings={vi.fn()}
        projectId="proj-a"
        onSelectFinding={vi.fn()}
      />,
    );

    const toggleTitle = i18n.t("agent:driftPanelTitle", { defaultValue: "攻击面漂移与跨轮次对比" });
    const expandBtn = screen.getByRole("button", {
      name: i18n.t("agent:driftExpandCompare", { defaultValue: "展开对比" }),
    });
    await user.click(expandBtn);

    await waitFor(() => {
      expect(screen.getByRole("combobox", { name: i18n.t("agent:driftBaselineLabel") })).toBeInTheDocument();
    });

    // Switch to task-b; key={task.id} remounts panel cleanly back to collapsed state with empty candidates
    rerender(
      <StageReportingView
        task={makeTask({ id: "task-b", project_id: "proj-a" })}
        findings={[]}
        legacy={false}
        canTriage={false}
        focusId={null}
        refreshFindings={vi.fn()}
        projectId="proj-a"
        onSelectFinding={vi.fn()}
      />,
    );

    expect(screen.getByText(toggleTitle)).toBeInTheDocument();
    expect(
      screen.queryByRole("combobox", { name: i18n.t("agent:driftBaselineLabel") }),
    ).not.toBeInTheDocument();
  });

  it("F6: remounts PocReplayWorkshop when finding.id changes while open", async () => {
    const user = userEvent.setup();
    const findingA = makeFinding({
      id: "finding-a",
      task_id: "task-a",
      poc_code: "print('poc-alpha')",
    });
    const findingB = makeFinding({
      id: "finding-b",
      task_id: "task-a",
      poc_code: "print('poc-beta')",
    });

    const { rerender } = render(
      <VerificationPacketCard finding={findingA} taskId="task-a" />,
    );

    await user.click(
      screen.getByRole("button", { name: i18n.t("agent:verificationActionReplayWorkshop") }),
    );
    const editorA = await screen.findByRole("textbox");
    expect(editorA).toHaveValue("print('poc-alpha')");

    fireEvent.change(editorA, { target: { value: "print('edited-alpha')" } });
    expect(editorA).toHaveValue("print('edited-alpha')");

    rerender(<VerificationPacketCard finding={findingB} taskId="task-a" />);

    await waitFor(() => {
      expect(screen.getByRole("textbox")).toHaveValue("print('poc-beta')");
    });
  });

  it("F7: invalidates useReportExport preview cache when findings content changes", async () => {
    const reportTask = makeTask({ id: "task-export-1" });
    const getSpy = vi.spyOn(apiClient, "get").mockImplementation(async (_url, config) => {
      if (config?.params?.format === "markdown") {
        return { data: "# Raw Markdown Report" };
      }
      return {
        data: {
          findings: [{ id: "f-1", title: "SQLi", severity: "high" }],
        },
      };
    });

    const initialFindings = [makeFinding({ id: "f-1", poc_code: "old-poc", suppressed: false })];
    const { result, rerender } = renderHook(
      ({ findings }: { findings: agentTasksApi.AgentFinding[] }) =>
        useReportExport({
          open: true,
          onOpenChange: vi.fn(),
          task: reportTask,
          findings,
        }),
      { initialProps: { findings: initialFindings } },
    );

    await waitFor(() => {
      expect(result.current.preview.loading).toBe(false);
    });
    expect(result.current.preview.content).toBe("# Raw Markdown Report");

    // Same content in a new array reference must not cause a cache bust or refetch
    const callsBeforeClone = getSpy.mock.calls.length;
    rerender({ findings: [{ ...initialFindings[0] }] });
    await waitFor(() => {
      expect(result.current.preview.loading).toBe(false);
    });
    expect(getSpy.mock.calls.length).toBe(callsBeforeClone);

    // Flipping suppressed to true on markdown triggers structured JSON-backed markdown rebuild
    rerender({ findings: [{ ...initialFindings[0], suppressed: true }] });
    await waitFor(() => {
      expect(getSpy).toHaveBeenCalledWith(
        "/agent-tasks/task-export-1/report",
        expect.objectContaining({
          params: expect.objectContaining({ format: "json" }),
        }),
      );
    });

    // Switch to JSON preview and verify updating poc_code refreshes cached preview
    act(() => {
      result.current.setActiveFormat("json");
    });
    await waitFor(() => {
      expect(result.current.preview.content).toContain("old-poc");
    });

    rerender({ findings: [{ ...initialFindings[0], poc_code: "new-poc", suppressed: true }] });
    await waitFor(() => {
      expect(result.current.preview.content).toContain("new-poc");
    });
    expect(result.current.preview.content).not.toContain("old-poc");
  });

  it("F8: awaits clipboard.writeText and toasts error on rejection in useSshKeyState", async () => {
    const clipboardDeferred = createDeferred<void>();
    const writeText = vi
      .fn()
      .mockReturnValueOnce(clipboardDeferred.promise)
      .mockRejectedValueOnce(new Error("permission denied"));
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      writable: true,
      value: { writeText },
    });

    const toastSuccessSpy = vi.spyOn(toast, "success").mockImplementation(() => "");
    const toastErrorSpy = vi.spyOn(toast, "error").mockImplementation(() => "");
    vi.spyOn(sshKeysApi, "getSSHKey").mockResolvedValueOnce({
      has_key: true,
      public_key: "ssh-ed25519 AAAATEST shadowlens",
      fingerprint: "SHA256:test",
    });

    const { result } = renderHook(() => useSshKeyState());
    await waitFor(() => {
      expect(result.current.sshKey.public_key).toBe("ssh-ed25519 AAAATEST shadowlens");
    });

    let copyPromise!: Promise<void>;
    act(() => {
      copyPromise = result.current.handleCopyPublicKey();
    });
    expect(toastSuccessSpy).not.toHaveBeenCalled();

    await act(async () => {
      clipboardDeferred.resolve(undefined);
      await copyPromise;
    });
    expect(toastSuccessSpy).toHaveBeenCalledWith(i18n.t("system:publicKeyCopiedToClipboard"));
    expect(toastErrorSpy).not.toHaveBeenCalled();

    toastSuccessSpy.mockClear();
    await act(async () => {
      await result.current.handleCopyPublicKey();
    });
    expect(toastSuccessSpy).not.toHaveBeenCalled();
    expect(toastErrorSpy).toHaveBeenCalledWith(i18n.t("agent:copyFailed"));
  });
});
