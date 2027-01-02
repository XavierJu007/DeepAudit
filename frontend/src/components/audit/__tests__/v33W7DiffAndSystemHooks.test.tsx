import axios from "axios";
import { act, cleanup, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { toast } from "sonner";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import * as diffAndSarif from "@/shared/api/diffAndSarif";
import type { DiffFindingItem, TaskDiffResponse } from "@/shared/api/diffAndSarif";
import * as sshKeysApi from "@/shared/api/sshKeys";
import { api } from "@/shared/config/database";
import type { Project } from "@/shared/types";
import { BaselineDiffPanel } from "../BaselineDiffPanel";
import { useProjects, useTaskForm } from "../hooks/useTaskForm";
import { LlmTestResultPanel } from "@/components/system/system-config/LlmTestResultPanel";
import { useSshKeyState } from "@/components/system/system-config/useSshKeyState";

const originalClipboardDescriptor = Object.getOwnPropertyDescriptor(navigator, "clipboard");

function makeFinding(overrides: Partial<DiffFindingItem> = {}): DiffFindingItem {
  return {
    id: "f-1",
    fingerprint: "fp-1",
    title: "SQL injection in user lookup",
    severity: "high",
    category: "injection",
    cwe_id: "CWE-89",
    file_path: "src/db/users.ts",
    line_start: 12,
    line_end: 18,
    status: "confirmed",
    grounding_status: "grounded",
    critic_verdict: "confirmed",
    code_snippet: "query(sql)",
    ...overrides,
  };
}

function makeDiffResponse(overrides: Partial<TaskDiffResponse> = {}): TaskDiffResponse {
  return {
    baseline_task_id: "task-base-12345678",
    current_task_id: "task-curr-9999",
    summary: {
      baseline_total: 4,
      current_total: 5,
      new_count: 2,
      fixed_count: 1,
      persistent_count: 1,
      by_severity_new: { critical: 1, high: 1, medium: 0, low: 0, info: 0 },
      by_severity_fixed: { medium: 1 },
    },
    new_findings: [
      makeFinding({
        id: "new-1",
        fingerprint: "fp-new-1",
        title: "Command injection",
        severity: "critical",
        file_path: "src/exec.ts",
        line_start: 10,
        line_end: 14,
        cwe_id: "CWE-78",
        category: "rce",
        status: "confirmed",
      }),
      makeFinding({
        id: "new-2",
        fingerprint: "fp-new-2",
        title: "",
        severity: "",
        file_path: "src/single.ts",
        line_start: 22,
        line_end: 22,
        cwe_id: null,
        category: null,
        status: null,
      }),
    ],
    fixed_findings: [
      makeFinding({
        id: "fix-1",
        fingerprint: "fp-fix-1",
        title: "Weak hash algorithm",
        severity: "medium",
        file_path: "src/crypto.ts",
        line_start: null,
        line_end: null,
        cwe_id: "CWE-327",
        category: null,
        status: "fixed",
      }),
    ],
    persistent_findings: [
      makeFinding({
        id: "per-1",
        fingerprint: "fp-per-1",
        title: "Missing rate limit",
        severity: "unknown-level",
        file_path: "",
        line_start: null,
        line_end: null,
        cwe_id: null,
        category: "dos",
        status: "open",
      }),
    ],
    ...overrides,
  };
}

function makeProject(overrides: Partial<Project> = {}): Project {
  return {
    id: "proj-1",
    name: "Demo Repo",
    source_type: "repository",
    default_branch: "main",
    programming_languages: "[]",
    owner_id: "user-1",
    is_active: true,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    ...overrides,
  };
}

function stubClipboard() {
  const writeText = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    writable: true,
    value: { writeText },
  });
  return writeText;
}

async function selectRadixOption(
  user: ReturnType<typeof userEvent.setup>,
  combobox: HTMLElement,
  optionName: string,
) {
  await user.click(combobox);
  await user.click(await screen.findByRole("option", { name: optionName }));
}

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

describe("BaselineDiffPanel", () => {
  it("shows loading state, renders summary buckets, severity dots, resolved baseline badge, and switches tabs", async () => {
    const user = userEvent.setup();
    let resolveDiff!: (value: TaskDiffResponse) => void;
    const getDiffSpy = vi.spyOn(diffAndSarif, "getTaskDiff").mockImplementationOnce(
      () => new Promise(resolve => {
        resolveDiff = resolve;
      }),
    );

    render(<BaselineDiffPanel kind="agent" taskId="task-curr-9999" />);

    expect(screen.getByRole("status")).toHaveTextContent("Comparing against baseline…");
    expect(getDiffSpy).toHaveBeenCalledWith("agent", "task-curr-9999", undefined, expect.any(AbortSignal));

    await act(async () => {
      resolveDiff(makeDiffResponse());
    });

    await waitFor(() => {
      expect(screen.queryByRole("status")).not.toBeInTheDocument();
    });

    expect(screen.getByText("Baseline: task-bas")).toBeVisible();
    expect(screen.getByText("+ 2")).toBeVisible();
    expect(screen.getByText("- 1")).toBeVisible();
    expect(screen.getByText("= 1")).toBeVisible();
    expect(screen.getByText("Baseline 4")).toBeVisible();
    expect(screen.getByText("Current 5")).toBeVisible();
    expect(screen.getByTitle("critical: 1")).toBeInTheDocument();
    expect(screen.getByTitle("high: 1")).toBeInTheDocument();
    expect(screen.queryByTitle("medium: 0")).not.toBeInTheDocument();
    expect(screen.getByTitle("medium: 1")).toBeInTheDocument();

    const newPanel = screen.getByRole("tabpanel");
    const newRows = within(newPanel).getAllByRole("listitem");
    expect(newRows).toHaveLength(2);
    expect(newRows[0]).toHaveTextContent("Command injection");
    expect(newRows[0]).toHaveTextContent("src/exec.ts:10-14");
    expect(newRows[0]).toHaveTextContent("CWE-78 · rce");
    expect(newRows[0]).toHaveTextContent("Confirmed");
    expect(newRows[1]).toHaveTextContent("Untitled finding");
    expect(newRows[1]).toHaveTextContent("src/single.ts:22");
    expect(newRows[1]).toHaveTextContent("info");

    const fixedTab = screen.getByRole("tab", { name: /Fixed/ });
    await user.click(fixedTab);
    expect(fixedTab).toHaveAttribute("aria-selected", "true");
    const fixedRows = within(screen.getByRole("tabpanel")).getAllByRole("listitem");
    expect(fixedRows).toHaveLength(1);
    expect(fixedRows[0]).toHaveTextContent("Weak hash algorithm");
    expect(fixedRows[0]).toHaveTextContent("src/crypto.ts");
    expect(fixedRows[0]).not.toHaveTextContent("src/crypto.ts:");
    expect(fixedRows[0]).toHaveTextContent("CWE-327");
    expect(fixedRows[0]).toHaveTextContent("Fixed");

    const persistentTab = screen.getByRole("tab", { name: /Persistent/ });
    await user.click(persistentTab);
    expect(persistentTab).toHaveAttribute("aria-selected", "true");
    const persistentRows = within(screen.getByRole("tabpanel")).getAllByRole("listitem");
    expect(persistentRows).toHaveLength(1);
    expect(persistentRows[0]).toHaveTextContent("Missing rate limit");
    expect(persistentRows[0]).toHaveTextContent("unknown-level");
    expect(persistentRows[0]).toHaveTextContent("dos");
    expect(persistentRows[0]).toHaveTextContent("Pending");
  });

  it("renders empty tab messages when all diff buckets are empty", async () => {
    const user = userEvent.setup();
    vi.spyOn(diffAndSarif, "getTaskDiff").mockResolvedValue(
      makeDiffResponse({
        summary: {
          baseline_total: 0,
          current_total: 0,
          new_count: 0,
          fixed_count: 0,
          persistent_count: 0,
          by_severity_new: {},
          by_severity_fixed: { critical: 0 },
        },
        new_findings: [],
        fixed_findings: [],
        persistent_findings: [],
      }),
    );

    render(<BaselineDiffPanel kind="audit" taskId="audit-1" />);

    expect(await screen.findByText("No new findings compared with the baseline.")).toBeVisible();
    await user.click(screen.getByRole("tab", { name: /Fixed/ }));
    expect(screen.getByText("No findings were fixed compared with the baseline.")).toBeVisible();
    await user.click(screen.getByRole("tab", { name: /Persistent/ }));
    expect(screen.getByText("No persistent findings across both scans.")).toBeVisible();
  });

  it("dedupes candidates, reloads with selected baseline, hides resolved badge when matched, and resets on prop change", async () => {
    const user = userEvent.setup();
    const getDiffSpy = vi.spyOn(diffAndSarif, "getTaskDiff").mockResolvedValue(
      makeDiffResponse({ baseline_task_id: "base-a" }),
    );

    const candidates = [
      { id: "", label: "Empty" },
      { id: "task-self", label: "Self Task" },
      { id: "base-a", label: "Scan A" },
      { id: "base-a", label: "Duplicate Scan A" },
      { id: "base-b", label: "Scan B" },
    ];

    const { rerender } = render(
      <BaselineDiffPanel kind="audit" taskId="task-self" candidates={candidates} initialBaselineId="base-a" />,
    );

    await waitFor(() => {
      expect(getDiffSpy).toHaveBeenCalledWith("audit", "task-self", "base-a", expect.any(AbortSignal));
    });
    expect(screen.queryByText(/Baseline: base-a/)).not.toBeInTheDocument();

    const selector = screen.getByRole("combobox", { name: "Baseline task" });
    await user.click(selector);
    const options = await screen.findAllByRole("option");
    expect(options.map(option => option.textContent)).toEqual([
      "Auto (latest previous completed)",
      "Scan A",
      "Scan B",
    ]);
    await user.click(screen.getByRole("option", { name: "Scan B" }));

    await waitFor(() => {
      expect(getDiffSpy).toHaveBeenLastCalledWith("audit", "task-self", "base-b", expect.any(AbortSignal));
    });

    await selectRadixOption(user, selector, "Auto (latest previous completed)");
    await waitFor(() => {
      expect(getDiffSpy).toHaveBeenLastCalledWith("audit", "task-self", undefined, expect.any(AbortSignal));
    });

    rerender(
      <BaselineDiffPanel kind="audit" taskId="task-other" candidates={candidates} initialBaselineId="base-b" />,
    );
    await waitFor(() => {
      expect(getDiffSpy).toHaveBeenLastCalledWith("audit", "task-other", "base-b", expect.any(AbortSignal));
    });
  });

  it("renders no-baseline empty state when baseline_task_id is null", async () => {
    vi.spyOn(diffAndSarif, "getTaskDiff").mockResolvedValue(
      makeDiffResponse({
        baseline_task_id: null,
        summary: {
          baseline_total: 0,
          current_total: 7,
          new_count: 0,
          fixed_count: 0,
          persistent_count: 0,
          by_severity_new: {},
          by_severity_fixed: {},
        },
        new_findings: [],
        fixed_findings: [],
        persistent_findings: [],
      }),
    );

    render(<BaselineDiffPanel kind="agent" taskId="task-first" />);

    expect(await screen.findByText("No baseline task available")).toBeVisible();
    expect(screen.getByText(/Current scan has 7 findings\./)).toBeVisible();
  });

  it("renders Error and fallback error alerts and retries or refreshes cleanly", async () => {
    const user = userEvent.setup();
    const getDiffSpy = vi
      .spyOn(diffAndSarif, "getTaskDiff")
      .mockRejectedValueOnce(new Error("Upstream timeout"))
      .mockRejectedValueOnce("non-error failure")
      .mockResolvedValueOnce(makeDiffResponse())
      .mockResolvedValueOnce(makeDiffResponse({ baseline_task_id: "task-reloaded" }));

    render(<BaselineDiffPanel kind="agent" taskId="task-err" />);

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Could not load baseline diff: Upstream timeout",
    );

    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Could not load baseline diff: Could not load baseline diff",
    );

    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Command injection")).toBeVisible();

    await user.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => {
      expect(getDiffSpy).toHaveBeenCalledTimes(4);
    });
    expect(await screen.findByText("Baseline: task-rel")).toBeVisible();
  });

  it("ignores axios cancellation errors without displaying an error alert", async () => {
    vi.spyOn(diffAndSarif, "getTaskDiff").mockRejectedValueOnce(new axios.CanceledError("aborted"));

    render(<BaselineDiffPanel kind="audit" taskId="task-cancel" />);

    await waitFor(() => {
      expect(screen.queryByRole("status")).not.toBeInTheDocument();
    });
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});

describe("useTaskForm & useProjects", () => {
  it("initializes defaults, survives default config failure, tracks preselected project, updates fields/patterns, and resets", async () => {
    vi.spyOn(api, "getDefaultConfig").mockRejectedValue(new Error("offline"));

    const { result, rerender } = renderHook(
      ({ preselectedProjectId }) => useTaskForm(preselectedProjectId),
      { initialProps: { preselectedProjectId: "proj-init" as string | undefined } },
    );

    await waitFor(() => {
      expect(api.getDefaultConfig).toHaveBeenCalledTimes(1);
    });
    expect(result.current.taskForm.project_id).toBe("proj-init");
    expect(result.current.taskForm.task_type).toBe("repository");
    expect(result.current.taskForm.branch_name).toBe("main");
    expect(result.current.taskForm.exclude_patterns).toEqual([
      "node_modules/**",
      ".git/**",
      "dist/**",
      "build/**",
      "*.log",
    ]);

    rerender({ preselectedProjectId: "proj-next" });
    expect(result.current.taskForm.project_id).toBe("proj-next");

    rerender({ preselectedProjectId: undefined });
    expect(result.current.taskForm.project_id).toBe("proj-next");

    act(() => {
      result.current.updateForm({ branch_name: "release/v2", task_type: "instant" });
      result.current.updateScanConfig({ include_docs: true, max_file_size: 500 });
      result.current.setSelectedFiles(["src/a.ts", "src/b.ts"]);
    });

    expect(result.current.taskForm.branch_name).toBe("release/v2");
    expect(result.current.taskForm.task_type).toBe("instant");
    expect(result.current.taskForm.scan_config).toEqual({
      include_tests: true,
      include_docs: true,
      max_file_size: 500,
      analysis_depth: "standard",
      file_paths: ["src/a.ts", "src/b.ts"],
    });

    act(() => {
      result.current.addExcludePattern("   ");
      result.current.addExcludePattern("  vendor/**  ");
      result.current.addExcludePattern("vendor/**");
      result.current.toggleExcludePattern("*.log");
      result.current.toggleExcludePattern("coverage/**");
      result.current.removeExcludePattern("dist/**");
    });

    expect(result.current.taskForm.exclude_patterns).toEqual([
      "node_modules/**",
      ".git/**",
      "build/**",
      "vendor/**",
      "coverage/**",
    ]);

    act(() => {
      result.current.setSelectedFiles(undefined);
    });
    expect(result.current.taskForm.scan_config.file_paths).toBeUndefined();

    act(() => {
      result.current.resetForm();
    });
    expect(result.current.taskForm).toEqual({
      project_id: "",
      task_type: "repository",
      branch_name: "main",
      exclude_patterns: ["node_modules/**", ".git/**", "dist/**", "build/**", "*.log"],
      scan_config: {
        include_tests: true,
        include_docs: false,
        max_file_size: 200,
        analysis_depth: "standard",
      },
    });
  });

  it("loads active projects via getAllProjects, falls back to getProjects, and toasts on failure", async () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const toastErrorSpy = vi.spyOn(toast, "error").mockImplementation(() => "");
    const getAllSpy = vi.spyOn(api, "getAllProjects").mockResolvedValueOnce([
      makeProject({ id: "active-1", is_active: true }),
      makeProject({ id: "inactive-1", is_active: false }),
    ]);

    const { result } = renderHook(() => useProjects());
    expect(result.current.loading).toBe(false);

    await act(async () => {
      await result.current.loadProjects();
    });
    expect(getAllSpy).toHaveBeenCalledTimes(1);
    expect(result.current.projects.map(project => project.id)).toEqual(["active-1"]);
    expect(result.current.loading).toBe(false);

    const originalGetAll = Object.getOwnPropertyDescriptor(api, "getAllProjects");
    Object.defineProperty(api, "getAllProjects", {
      configurable: true,
      writable: true,
      value: undefined,
    });
    try {
      const getProjectsSpy = vi.spyOn(api, "getProjects").mockResolvedValueOnce([
        makeProject({ id: "fallback-active", is_active: true }),
        makeProject({ id: "fallback-inactive", is_active: false }),
      ]);
      await act(async () => {
        await result.current.loadProjects();
      });
      expect(getProjectsSpy).toHaveBeenCalledTimes(1);
      expect(result.current.projects.map(project => project.id)).toEqual(["fallback-active"]);
    } finally {
      if (originalGetAll) {
        Object.defineProperty(api, "getAllProjects", originalGetAll);
      }
    }

    getAllSpy.mockRejectedValueOnce(new Error("boom"));
    await act(async () => {
      await result.current.loadProjects();
    });
    expect(errorSpy).toHaveBeenCalledWith("Failed to load projects:", expect.any(Error));
    expect(toastErrorSpy).toHaveBeenCalledWith("Could not load projects");
    expect(result.current.loading).toBe(false);
  });
});

describe("LlmTestResultPanel", () => {
  it("renders success state without debug button when debug payload is absent", () => {
    const { container } = render(
      <LlmTestResultPanel
        result={{ success: true, message: "Connected to model gpt-4.1" }}
        showDebugInfo={false}
        onToggleDebugInfo={vi.fn()}
      />,
    );

    expect(container.firstChild).toHaveClass("border-emerald-500/60");
    expect(screen.getByText("Connected to model gpt-4.1")).toHaveClass("text-emerald-700");
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("toggles debug visibility on error state", async () => {
    const user = userEvent.setup();
    const onToggle = vi.fn();
    const { container } = render(
      <LlmTestResultPanel
        result={{
          success: false,
          message: "Connection failed: 401 Unauthorized",
          debug: { provider: "openai", elapsed_time_ms: 42 },
        }}
        showDebugInfo={false}
        onToggleDebugInfo={onToggle}
      />,
    );

    expect(container.firstChild).toHaveClass("border-rose-500/60");
    expect(screen.getByText("Connection failed: 401 Unauthorized")).toHaveClass("text-rose-700");
    const button = screen.getByRole("button", { name: "Show debug information" });
    await user.click(button);
    expect(onToggle).toHaveBeenCalledTimes(1);
    expect(screen.queryByText("Connection details:")).not.toBeInTheDocument();
  });

  it("renders full connection latency, saved settings, test parameters, and error diagnostics", () => {
    render(
      <LlmTestResultPanel
        result={{
          success: false,
          message: "Test failed",
          debug: {
            provider: "openai_compatible",
            model_used: "gpt-4.1-mini",
            base_url_used: "https://relay.example.com/v1",
            adapter_type: "openai",
            api_key_length: 51,
            elapsed_time_ms: 187,
            saved_config: {
              temperature: 0.2,
              max_tokens: 8192,
              timeout_ms: 60000,
              gap_ms: 500,
              concurrency: 4,
              max_analyze_files: 100,
              output_language: "en",
            },
            test_params: {
              temperature: 0,
              timeout: 15,
              max_tokens: 128,
            },
            error_category: "auth_error",
            error_type: "AuthenticationError",
            status_code: 401,
            api_response: '{"error":"invalid_api_key"}',
            error_message: "Invalid API key provided",
            traceback: "Traceback (most recent call last):\n  File 'client.py'",
          },
        }}
        showDebugInfo
        onToggleDebugInfo={vi.fn()}
      />,
    );

    expect(screen.getByRole("button", { name: "Hide debug information" })).toBeVisible();
    expect(screen.getByText("Connection details:")).toBeVisible();
    expect(screen.getByText("openai_compatible")).toBeVisible();
    expect(screen.getByText("gpt-4.1-mini")).toBeVisible();
    expect(screen.getByText("https://relay.example.com/v1")).toBeVisible();
    expect(screen.getByText("openai")).toBeVisible();
    expect(screen.getByText("Supplied key length: 51")).toBeVisible();
    expect(screen.getByText("187 ms")).toBeVisible();

    expect(screen.getByText("Saved settings:")).toBeVisible();
    expect(screen.getByText("0.2")).toBeVisible();
    expect(screen.getByText("8192")).toBeVisible();
    expect(screen.getByText("60000 ms")).toBeVisible();
    expect(screen.getByText("500 ms")).toBeVisible();
    expect(screen.getByText("4")).toBeVisible();
    expect(screen.getByText("100")).toBeVisible();
    expect(screen.getByText("en")).toBeVisible();

    expect(screen.getByText("Test parameters:")).toBeVisible();
    expect(screen.getByText("15s")).toBeVisible();
    expect(screen.getByText("128")).toBeVisible();

    expect(screen.getByText("auth_error")).toBeVisible();
    expect(screen.getByText("AuthenticationError")).toBeVisible();
    expect(screen.getByText("401")).toBeVisible();
    expect(screen.getByText('{"error":"invalid_api_key"}')).toBeVisible();
    expect(screen.getByText("Invalid API key provided")).toBeVisible();
    expect(screen.getByText("Full stack trace")).toBeVisible();
    expect(screen.getByText(/Traceback \(most recent call last\):/)).toBeInTheDocument();
  });

  it("renders fallback labels when debug metadata fields are omitted", () => {
    render(
      <LlmTestResultPanel
        result={{
          success: true,
          message: "OK",
          debug: {
            provider: "ollama",
            model_requested: "qwen2.5-coder",
            base_url_requested: "http://localhost:11434/v1",
            saved_config: {},
            test_params: {},
          },
        }}
        showDebugInfo
        onToggleDebugInfo={vi.fn()}
      />,
    );

    expect(screen.getByText("qwen2.5-coder")).toBeVisible();
    expect(screen.getByText("http://localhost:11434/v1")).toBeVisible();
    expect(screen.getByText("Elapsed:").parentElement).toHaveTextContent("Elapsed: N/A ms");
    expect(screen.getAllByText("N/A ms")).toHaveLength(3);
    expect(screen.getByText("N/As")).toBeVisible();
    expect(screen.queryByText(/Supplied key length/)).not.toBeInTheDocument();
    expect(screen.getAllByText("N/A")).toHaveLength(8);
  });

  it("uses (default) base URL and N/A model fallback when neither used nor requested values exist", () => {
    render(
      <LlmTestResultPanel
        result={{
          success: true,
          message: "OK",
          debug: {
            provider: "openai",
            elapsed_time_ms: 0,
            api_key_length: 0,
          },
        }}
        showDebugInfo
        onToggleDebugInfo={vi.fn()}
      />,
    );

    expect(screen.getByText("(default)")).toBeVisible();
    expect(screen.getByText("0 ms")).toBeVisible();
    expect(screen.getByText("Supplied key length: 0")).toBeVisible();
  });
});

describe("useSshKeyState", () => {
  it("loads existing SSH key on mount and copies public key when available", async () => {
    const writeText = stubClipboard();
    const toastSuccessSpy = vi.spyOn(toast, "success").mockImplementation(() => "");
    vi.spyOn(sshKeysApi, "getSSHKey").mockResolvedValueOnce({
      has_key: true,
      public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest shadowlens",
      fingerprint: "SHA256:abcdef123456",
    });

    const { result } = renderHook(() => useSshKeyState());

    await waitFor(() => {
      expect(result.current.sshKey).toEqual({
        has_key: true,
        public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest shadowlens",
        fingerprint: "SHA256:abcdef123456",
      });
    });

    await act(async () => {
      await result.current.handleCopyPublicKey();
    });
    expect(writeText).toHaveBeenCalledWith("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest shadowlens");
    expect(toastSuccessSpy).toHaveBeenCalledWith("Public key copied to clipboard");
  });

  it("handles initial load failure and no-ops copy when no public key exists", async () => {
    const writeText = stubClipboard();
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    vi.spyOn(sshKeysApi, "getSSHKey").mockRejectedValueOnce(new Error("network down"));

    const { result } = renderHook(() => useSshKeyState());

    await waitFor(() => {
      expect(errorSpy).toHaveBeenCalledWith("Failed to load SSH key:", expect.any(Error));
    });
    expect(result.current.sshKey).toEqual({ has_key: false });

    await act(async () => {
      await result.current.handleCopyPublicKey();
    });
    expect(writeText).not.toHaveBeenCalled();
  });

  it("generates and deletes SSH keys with detail and fallback error handling", async () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const toastSuccessSpy = vi.spyOn(toast, "success").mockImplementation(() => "");
    const toastErrorSpy = vi.spyOn(toast, "error").mockImplementation(() => "");
    vi.spyOn(sshKeysApi, "getSSHKey").mockResolvedValueOnce({ has_key: false });

    const generateSpy = vi
      .spyOn(sshKeysApi, "generateSSHKey")
      .mockResolvedValueOnce({
        public_key: "ssh-ed25519 GEN",
        fingerprint: "SHA256:generated",
        message: "SSH key generated",
      })
      .mockRejectedValueOnce({ response: { data: { detail: "Key generation denied" } } })
      .mockRejectedValueOnce({ response: { data: { detail: "" } } });

    const deleteSpy = vi
      .spyOn(sshKeysApi, "deleteSSHKey")
      .mockRejectedValueOnce({ response: { data: { detail: "Delete forbidden" } } })
      .mockRejectedValueOnce(new Error("timeout"))
      .mockResolvedValueOnce({ message: "Deleted" });

    const { result } = renderHook(() => useSshKeyState());
    await waitFor(() => expect(sshKeysApi.getSSHKey).toHaveBeenCalledTimes(1));

    await act(async () => {
      await result.current.handleGenerateSSHKey();
    });
    expect(generateSpy).toHaveBeenCalledTimes(1);
    expect(result.current.generatingKey).toBe(false);
    expect(result.current.sshKey).toEqual({
      has_key: true,
      public_key: "ssh-ed25519 GEN",
      fingerprint: "SHA256:generated",
    });
    expect(toastSuccessSpy).toHaveBeenCalledWith("SSH key generated");

    await act(async () => {
      await result.current.handleGenerateSSHKey();
      await result.current.handleGenerateSSHKey();
    });
    expect(toastErrorSpy).toHaveBeenCalledWith("Key generation denied");
    expect(toastErrorSpy).toHaveBeenCalledWith("Could not generate SSH key");
    expect(result.current.generatingKey).toBe(false);

    act(() => {
      result.current.setShowDeleteKeyDialog(true);
    });
    await act(async () => {
      await result.current.handleDeleteSSHKey();
      await result.current.handleDeleteSSHKey();
    });
    expect(toastErrorSpy).toHaveBeenCalledWith("Delete forbidden");
    expect(toastErrorSpy).toHaveBeenCalledWith("Could not delete SSH key");
    expect(result.current.showDeleteKeyDialog).toBe(true);
    expect(result.current.deletingKey).toBe(false);

    await act(async () => {
      await result.current.handleDeleteSSHKey();
    });
    expect(deleteSpy).toHaveBeenCalledTimes(3);
    expect(result.current.sshKey).toEqual({ has_key: false });
    expect(result.current.showDeleteKeyDialog).toBe(false);
    expect(toastSuccessSpy).toHaveBeenCalledWith("SSH key deleted");
    expect(errorSpy).toHaveBeenCalled();
  });

  it("validates SSH test URL, reports success/failure with truncated output, and handles thrown errors", async () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const toastSuccessSpy = vi.spyOn(toast, "success").mockImplementation(() => "");
    const toastErrorSpy = vi.spyOn(toast, "error").mockImplementation(() => "");
    vi.spyOn(sshKeysApi, "getSSHKey").mockResolvedValueOnce({ has_key: true, public_key: "pk" });

    const longOutput = "x".repeat(140);
    const testSpy = vi
      .spyOn(sshKeysApi, "testSSHKey")
      .mockResolvedValueOnce({ success: true, message: "ok", output: "Hi user!" })
      .mockResolvedValueOnce({ success: true, message: "ok" })
      .mockResolvedValueOnce({ success: false, message: "Auth denied", output: longOutput })
      .mockResolvedValueOnce({ success: false, message: "" })
      .mockRejectedValueOnce({ response: { data: { detail: "Bad host" } } })
      .mockRejectedValueOnce(null);

    const { result } = renderHook(() => useSshKeyState());
    await waitFor(() => expect(sshKeysApi.getSSHKey).toHaveBeenCalledTimes(1));

    await act(async () => {
      await result.current.handleTestSSHKey();
    });
    expect(testSpy).not.toHaveBeenCalled();
    expect(toastErrorSpy).toHaveBeenCalledWith("Enter a repository URL");

    act(() => {
      result.current.setTestRepoUrl("git@github.com:org/repo.git");
    });

    await act(async () => {
      await result.current.handleTestSSHKey();
      await result.current.handleTestSSHKey();
    });
    expect(testSpy).toHaveBeenCalledWith("git@github.com:org/repo.git");
    expect(toastSuccessSpy).toHaveBeenCalledWith("SSH connection successful");
    expect(logSpy).toHaveBeenCalledWith("SSH测试输出:", "Hi user!");

    await act(async () => {
      await result.current.handleTestSSHKey();
    });
    expect(toastErrorSpy).toHaveBeenCalledWith("Auth denied", {
      description: `Details: ${"x".repeat(100)}…`,
      duration: 5000,
    });
    expect(errorSpy).toHaveBeenCalledWith("SSH test failed:", longOutput);

    await act(async () => {
      await result.current.handleTestSSHKey();
    });
    expect(toastErrorSpy).toHaveBeenCalledWith("SSH connection failed", {
      description: undefined,
      duration: 5000,
    });

    await act(async () => {
      await result.current.handleTestSSHKey();
      await result.current.handleTestSSHKey();
    });
    expect(toastErrorSpy).toHaveBeenCalledWith("Bad host");
    expect(toastErrorSpy).toHaveBeenCalledWith("Could not test SSH key");
    expect(result.current.testingKey).toBe(false);
  });

  it("clears known_hosts across success, failure, and rejected branches", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const toastSuccessSpy = vi.spyOn(toast, "success").mockImplementation(() => "");
    const toastErrorSpy = vi.spyOn(toast, "error").mockImplementation(() => "");
    vi.spyOn(sshKeysApi, "getSSHKey").mockResolvedValueOnce({ has_key: false });

    const clearSpy = vi
      .spyOn(sshKeysApi, "clearKnownHosts")
      .mockResolvedValueOnce({ success: true, message: "Cleared 3 entries" })
      .mockResolvedValueOnce({ success: true, message: "" })
      .mockResolvedValueOnce({ success: false, message: "ignored" })
      .mockRejectedValueOnce({ response: { data: { detail: "Permission denied" } } })
      .mockRejectedValueOnce(new Error("boom"));

    const { result } = renderHook(() => useSshKeyState());
    await waitFor(() => expect(sshKeysApi.getSSHKey).toHaveBeenCalledTimes(1));

    await act(async () => {
      await result.current.handleClearKnownHosts();
      await result.current.handleClearKnownHosts();
      await result.current.handleClearKnownHosts();
      await result.current.handleClearKnownHosts();
      await result.current.handleClearKnownHosts();
    });

    expect(clearSpy).toHaveBeenCalledTimes(5);
    expect(toastSuccessSpy).toHaveBeenCalledWith("Cleared 3 entries");
    expect(toastSuccessSpy).toHaveBeenCalledWith("known_hosts cleared");
    expect(toastErrorSpy).toHaveBeenCalledWith("Permission denied");
    expect(toastErrorSpy).toHaveBeenCalledWith("Could not clear known_hosts");
    expect(result.current.clearingKnownHosts).toBe(false);
  });
});
