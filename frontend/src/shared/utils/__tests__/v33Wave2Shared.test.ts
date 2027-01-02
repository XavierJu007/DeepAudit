import * as React from "react";
import { AxiosError, AxiosHeaders } from "axios";
import { act, cleanup, fireEvent, render, renderHook, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import { apiClient } from "@/shared/api/serverClient";
import * as agentTasksApi from "@/shared/api/agentTasks";
import { api as databaseApi } from "@/shared/api/database";
import * as membersApi from "@/shared/api/members";
import * as promptsApi from "@/shared/api/prompts";
import * as rulesApi from "@/shared/api/rules";
import * as usersApi from "@/shared/api/users";
import { useAsync, useAsyncCallback } from "@/shared/hooks/useAsync";
import { errorHandler, ErrorType } from "@/shared/utils/errorHandler";
import { logger, LogCategory, LogLevel } from "@/shared/utils/logger";
import { extractApiErrorDetail, isSafeHttpUrl } from "@/shared/utils/utils";
import { deleteZipFile, getZipFileInfo, uploadZipFile } from "@/shared/utils/zipStorage";
import { Progress } from "@/components/ui/progress";
import { BranchSelector } from "@/components/ui/branch-selector";

vi.mock("sonner", () => ({
  toast: { error: vi.fn(), success: vi.fn(), warning: vi.fn(), info: vi.fn() },
}));

function makeAxiosError(status: number, data?: unknown): AxiosError {
  return new AxiosError(
    `Request failed with status code ${status}`,
    "ERR_BAD_RESPONSE",
    { headers: new AxiosHeaders() },
    undefined,
    {
      status,
      statusText: String(status),
      headers: {},
      config: { headers: new AxiosHeaders() },
      data,
    }
  );
}

beforeEach(async () => {
  await act(() => i18n.changeLanguage("en"));
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  logger.clearLogs();
});

describe("w1-fe-1 P1-1: encodeURIComponent across 6 API modules", () => {
  const raw = "foo/../users/me?x=1#y";
  const enc = encodeURIComponent(raw);
  const raw2 = "child/../../secret";
  const enc2 = encodeURIComponent(raw2);

  it("encodes path parameters in agentTasks, database, members, prompts, rules, and users APIs", async () => {
    const get = vi.spyOn(apiClient, "get").mockResolvedValue({ data: {} });
    const post = vi.spyOn(apiClient, "post").mockResolvedValue({ data: { task_id: raw2 } });
    const put = vi.spyOn(apiClient, "put").mockResolvedValue({ data: {} });
    const patch = vi.spyOn(apiClient, "patch").mockResolvedValue({ data: {} });
    const del = vi.spyOn(apiClient, "delete").mockResolvedValue({ data: {} });
    const getUri = vi.spyOn(apiClient, "getUri").mockReturnValue("/stream");

    await agentTasksApi.localizeAgentFindings(raw);
    await agentTasksApi.getAgentTask(raw);
    await agentTasksApi.startAgentTask(raw);
    await agentTasksApi.resumeAgentTask(raw);
    await agentTasksApi.expandAgentTaskSlices(raw, {});
    await agentTasksApi.cancelAgentTask(raw);
    await agentTasksApi.listAgentEvents(raw);
    await agentTasksApi.exportAgentEvents(raw, "json");
    await agentTasksApi.getAgentFindings(raw);
    await agentTasksApi.getAgentSlices(raw);
    await agentTasksApi.getAgentSignals(raw);
    await agentTasksApi.getAgentBlackboard(raw);
    await agentTasksApi.getAgentFinding(raw, raw2);
    await agentTasksApi.updateAgentFinding(raw, raw2, { status: "confirmed" });
    await agentTasksApi.getAgentFindingReviews(raw, raw2);
    await agentTasksApi.getAgentTaskSummary(raw);
    await agentTasksApi.getAgentTree(raw);
    await agentTasksApi.getAgentCheckpoints(raw);
    await agentTasksApi.getCheckpointDetail(raw, raw2);

    get.mockRejectedValueOnce(makeAxiosError(404));
    await agentTasksApi.getAgentTree(raw, true);

    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("stop")));
    await agentTasksApi.streamAgentEvents(raw).next().catch(() => undefined);
    expect(getUri).toHaveBeenCalledWith({
      url: `/agent-tasks/${enc}/events`,
      params: { after_sequence: 0 },
    });

    await databaseApi.getProjectById(raw);
    await databaseApi.getProjectFiles(raw);
    await databaseApi.getProjectBranches(raw);
    await databaseApi.uploadProjectZip(raw, new File(["z"], "a.zip"));
    await databaseApi.updateProject(raw, {});
    await databaseApi.deleteProject(raw);
    await databaseApi.restoreProject(raw);
    await databaseApi.permanentlyDeleteProject(raw);
    await databaseApi.getAuditTaskById(raw);
    await databaseApi.createAuditTask({ project_id: raw } as never);
    await databaseApi.cancelAuditTask(raw);
    await databaseApi.getAuditIssues(raw);
    await databaseApi.updateAuditIssue(raw, raw2, {});
    await databaseApi.getAuditIssueReviews(raw, raw2);
    await databaseApi.deleteInstantAnalysis(raw);
    await databaseApi.exportTaskReportPDF(raw);
    await databaseApi.exportInstantReportPDF(raw);

    await membersApi.getProjectMembers(raw);
    await membersApi.getMemberCandidates(raw, "a");
    await membersApi.addProjectMember(raw, { role: "member", email: "a@example.com" });
    await membersApi.updateProjectMember(raw, raw2, { role: "viewer" });
    await membersApi.removeProjectMember(raw, raw2);

    await promptsApi.getPromptTemplate(raw);
    await promptsApi.updatePromptTemplate(raw, {});
    await promptsApi.deletePromptTemplate(raw);
    await promptsApi.setDefaultPromptTemplate(raw);

    await rulesApi.getRuleSet(raw);
    await rulesApi.updateRuleSet(raw, {});
    await rulesApi.deleteRuleSet(raw);
    await rulesApi.exportRuleSet(raw);
    await rulesApi.addRuleToSet(raw, { rule_code: "R1", name: "n", category: "c" });
    await rulesApi.updateRule(raw, raw2, {});
    await rulesApi.deleteRule(raw, raw2);
    await rulesApi.toggleRule(raw, raw2);

    await usersApi.updateUser(raw, {});
    await usersApi.toggleUserStatus(raw);
    await usersApi.deleteUser(raw);

    const allUrls = [
      ...get.mock.calls.map((c) => c[0]),
      ...post.mock.calls.map((c) => c[0]),
      ...put.mock.calls.map((c) => c[0]),
      ...patch.mock.calls.map((c) => c[0]),
      ...del.mock.calls.map((c) => c[0]),
    ];
    expect(allUrls.length).toBeGreaterThan(40);
    for (const url of allUrls) {
      expect(url).not.toContain(raw);
      expect(url).not.toContain(raw2);
      expect(url).not.toContain("/..");
      expect(url).not.toContain("../");
      expect(url).not.toContain("?");
      expect(url).not.toContain("#");
    }
    expect(allUrls).toContain(`/agent-tasks/${enc}/findings/${enc2}`);
    expect(allUrls).toContain(`/agent-tasks/${enc}/agent-tree`);
    expect(allUrls).toContain(`/projects/${enc}/scan`);
    expect(allUrls).toContain(`/tasks/${enc2}`);
    expect(allUrls).toContain(`/projects/${enc}/members/${enc2}`);
    expect(allUrls).toContain(`/prompts/${enc}/set-default`);
    expect(allUrls).toContain(`/rules/${enc}/rules/${enc2}/toggle`);
    expect(allUrls).toContain(`/users/${enc}/toggle-status`);
  });

  it("encodes taskId in downloadAgentReport", async () => {
    const get = vi.spyOn(apiClient, "get").mockResolvedValue({ data: new Blob(["ok"]), headers: {} });
    const link = {
      href: "",
      setAttribute: vi.fn(),
      click: vi.fn(),
      parentNode: { removeChild: vi.fn() },
    } as unknown as HTMLAnchorElement;
    vi.spyOn(document, "createElement").mockReturnValue(link);
    vi.spyOn(document.body, "appendChild").mockReturnValue(link);
    if (!URL.createObjectURL) URL.createObjectURL = vi.fn(() => "blob:x");
    else vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:x");
    if (!URL.revokeObjectURL) URL.revokeObjectURL = vi.fn();
    else vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);

    await agentTasksApi.downloadAgentReport(raw);
    expect(get).toHaveBeenCalledWith(`/agent-tasks/${enc}/report`, expect.any(Object));
  });
});

describe("w1-fe-1 P1-2: database.ts propagates non-404 errors", () => {
  it("returns null on 404 only for nullable reads and propagates 403/500/network errors everywhere", async () => {
    const get = vi.spyOn(apiClient, "get");

    for (const [label, call] of [
      ["getProjectById", () => databaseApi.getProjectById("p1")],
      ["getAuditTaskById", () => databaseApi.getAuditTaskById("t1")],
      ["getDefaultConfig", () => databaseApi.getDefaultConfig()],
    ] as const) {
      get.mockRejectedValueOnce(makeAxiosError(404));
      expect(await call(), label).toBeNull();

      get.mockRejectedValueOnce(makeAxiosError(403));
      await expect(call(), label).rejects.toMatchObject({ response: { status: 403 } });

      get.mockRejectedValueOnce(makeAxiosError(500));
      await expect(call(), label).rejects.toMatchObject({ response: { status: 500 } });
    }

    for (const call of [
      () => databaseApi.getProjectFiles("p1"),
      () => databaseApi.getProjectBranches("p1"),
      () => databaseApi.getInstantAnalyses(),
      () => databaseApi.getProjectStats(),
      () => databaseApi.getDatabaseStats(),
      () => databaseApi.checkDatabaseHealth(),
    ]) {
      get.mockRejectedValueOnce(makeAxiosError(500));
      await expect(call()).rejects.toMatchObject({ response: { status: 500 } });

      get.mockRejectedValueOnce(new Error("network down"));
      await expect(call()).rejects.toThrow("network down");
    }
  });
});

describe("shared helpers: isSafeHttpUrl and extractApiErrorDetail", () => {
  it("validates http/https URLs strictly", () => {
    expect(isSafeHttpUrl("https://example.com/a?b=1")).toBe(true);
    expect(isSafeHttpUrl("  http://localhost:8080/health  ")).toBe(true);
    for (const bad of [
      "javascript:alert(1)",
      " JaVaScRiPt:alert(1)",
      "data:text/html,hi",
      "//example.com",
      "/relative/path",
      "https:example.com",
      "http://",
      "",
      null,
      { href: "https://example.com" },
    ]) {
      expect(isSafeHttpUrl(bad)).toBe(false);
    }
  });

  it("extracts FastAPI detail string or 422 array and falls back to message", () => {
    expect(extractApiErrorDetail({ detail: "Forbidden project" })).toBe("Forbidden project");
    expect(
      extractApiErrorDetail({
        detail: [
          { loc: ["body", "name"], msg: "Field required" },
          { loc: ["body", "url"], msg: "Invalid URL" },
        ],
      })
    ).toBe("Field required; Invalid URL");
    expect(extractApiErrorDetail({ message: "legacy message" })).toBe("legacy message");
    expect(extractApiErrorDetail({ detail: [] })).toBeUndefined();
    expect(extractApiErrorDetail(null)).toBeUndefined();
  });
});

describe("w1-fe-2 P1-1 & P1-2: zipStorage and errorHandler", () => {
  it("encodes projectId in zipStorage and normalizes FastAPI 422 detail arrays", async () => {
    const raw = "proj/../other";
    const enc = encodeURIComponent(raw);
    const get = vi.spyOn(apiClient, "get").mockResolvedValueOnce({ data: { has_file: true } });
    const del = vi.spyOn(apiClient, "delete").mockResolvedValueOnce({});
    const post = vi.spyOn(apiClient, "post").mockRejectedValueOnce(
      makeAxiosError(422, { detail: [{ msg: "Unsupported archive" }, { msg: "Too small" }] })
    );

    await getZipFileInfo(raw);
    expect(get).toHaveBeenCalledWith(`/projects/${enc}/zip`);

    await deleteZipFile(raw);
    expect(del).toHaveBeenCalledWith(`/projects/${enc}/zip`);

    const upload = await uploadZipFile(raw, new File(["x"], "bad.zip"));
    expect(post).toHaveBeenCalledWith(`/projects/${enc}/zip`, expect.any(FormData), expect.any(Object));
    expect(upload).toEqual({ success: false, message: "Unsupported archive; Too small" });
  });

  it("surfaces FastAPI detail in errorHandler for 400 and default 4xx statuses", () => {
    const err400 = errorHandler.handle(makeAxiosError(400, { detail: "Invalid branch name" }));
    expect(err400.type).toBe(ErrorType.VALIDATION);
    expect(err400.message).toBe("Invalid branch name");

    const err422 = errorHandler.handle(
      makeAxiosError(422, { detail: [{ loc: ["body", "code"], msg: "must not be empty" }] })
    );
    expect(err422.type).toBe(ErrorType.API);
    expect(err422.message).toBe("must not be empty");
  });
});

describe("w1-fe-2 P1-3: useAsync race, unmount, and stale-closure guards", () => {
  it("ignores stale responses from earlier dependency changes", async () => {
    const resolvers = new Map<string, (value: string) => void>();
    const fetchById = (id: string) =>
      new Promise<string>((resolve) => {
        resolvers.set(id, resolve);
      });

    const { result, rerender } = renderHook(
      ({ id }) => useAsync(() => fetchById(id), [id]),
      { initialProps: { id: "a" } }
    );

    rerender({ id: "b" });
    await act(async () => {
      resolvers.get("b")?.("member-b");
    });
    expect(result.current.data).toBe("member-b");
    expect(result.current.loading).toBe(false);

    await act(async () => {
      resolvers.get("a")?.("member-a");
    });
    expect(result.current.data).toBe("member-b");
  });

  it("uses latest closure on refetch even when dependencies omit it, and skips updates after unmount", async () => {
    let finish!: (value: string) => void;
    const { result, rerender, unmount } = renderHook(
      ({ label }) =>
        useAsync(
          () =>
            label === "initial"
              ? Promise.resolve("initial")
              : new Promise<string>((resolve) => {
                  finish = resolve;
                }),
          []
        ),
      { initialProps: { label: "initial" } }
    );

    await waitFor(() => expect(result.current.data).toBe("initial"));
    rerender({ label: "updated" });

    let refetchPromise!: Promise<void>;
    act(() => {
      refetchPromise = result.current.refetch();
    });
    expect(result.current.loading).toBe(true);

    unmount();
    await act(async () => {
      finish("late-after-unmount");
      await refetchPromise;
    });
    // No state error/warning and no regression in useAsyncCallback race handling.
    const cbResolvers: Array<(value: string) => void> = [];
    const { result: cbResult } = renderHook(() =>
      useAsyncCallback(
        () => new Promise<string>((resolve) => cbResolvers.push(resolve))
      )
    );
    act(() => {
      void cbResult.current[0]();
      void cbResult.current[0]();
    });
    await act(async () => {
      cbResolvers[1]("second");
    });
    await act(async () => {
      cbResolvers[0]("first");
    });
    expect(cbResult.current[1].data).toBe("second");
  });
});

describe("w1-fe-2 P1-4: logger.exportLogsAsCsv escaping and formula neutralization", () => {
  it("neutralizes formula prefixes and escapes embedded quotes per RFC 4180", () => {
    logger.log(LogLevel.INFO, LogCategory.SYSTEM, '=HYPERLINK("http://evil","x")', {
      method: "GET",
      note: 'a"b',
    });
    logger.log(LogLevel.WARN, LogCategory.SYSTEM, "+1+1");
    logger.log(LogLevel.WARN, LogCategory.SYSTEM, "-2+3");
    logger.log(LogLevel.WARN, LogCategory.SYSTEM, "@SUM(A1:A2)");
    logger.log(LogLevel.WARN, LogCategory.SYSTEM, "\t=cmd");
    logger.log(LogLevel.WARN, LogCategory.SYSTEM, "\r=cmd");

    const lines = logger.exportLogsAsCsv().split("\n");
    expect(lines[0]).toBe("Timestamp,Level,Category,Message,Data,URL");
    expect(lines[1]).toContain(`"'=HYPERLINK(""http://evil"",""x"")"`);
    expect(lines[1]).toContain(`"{""method"":""GET"",""note"":""a\\""b""}"`);
    expect(lines[2]).toContain(`"'+1+1"`);
    expect(lines[3]).toContain(`"'-2+3"`);
    expect(lines[4]).toContain(`"'@SUM(A1:A2)"`);
    expect(lines[5]).toContain(`"'\t=cmd"`);
    expect(lines[6]).toContain(`"'\r=cmd"`);
  });
});

describe("w1-fe-12 P1-1: Progress ARIA value/max and clamping", () => {
  it("forwards clamped value/max to Radix root and scales indicator by max", () => {
    const { rerender } = render(React.createElement(Progress, { value: 50, max: 200 }));
    const bar = screen.getByRole("progressbar");
    expect(bar).toHaveAttribute("aria-valuenow", "50");
    expect(bar).toHaveAttribute("aria-valuemax", "200");
    expect(bar).toHaveAttribute("data-state", "loading");
    expect(bar.firstElementChild).toHaveStyle({ transform: "translateX(-75%)" });

    rerender(React.createElement(Progress, { value: 250, max: 100 }));
    expect(bar).toHaveAttribute("aria-valuenow", "100");
    expect(bar.firstElementChild).toHaveStyle({ transform: "translateX(-0%)" });

    rerender(React.createElement(Progress, { value: -10, max: 100 }));
    expect(bar).toHaveAttribute("aria-valuenow", "0");
    expect(bar.firstElementChild).toHaveStyle({ transform: "translateX(-100%)" });

    rerender(React.createElement(Progress, { value: null }));
    expect(bar).toHaveAttribute("data-state", "indeterminate");
  });
});

describe("w1-fe-12 P1-2: BranchSelector wheel isolation and keyboard/ARIA listbox semantics", () => {
  it("exposes listbox ARIA relations, supports ArrowDown/ArrowUp/Enter selection, and avoids double scroll", async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();

    render(
      React.createElement(BranchSelector, {
        value: "main",
        onChange,
        branches: ["main", "develop", "release/v1"],
      })
    );

    const trigger = screen.getByRole("combobox");
    await user.click(trigger);

    const listbox = screen.getByRole("listbox");
    expect(trigger).toHaveAttribute("aria-controls", listbox.id);
    const search = screen.getByRole("textbox", { name: /search branches/i });
    const options = screen.getAllByRole("option");
    expect(options).toHaveLength(3);
    expect(options[0]).toHaveAttribute("aria-selected", "true");

    // Wheel inside listbox stops propagation without manually mutating scrollTop.
    Object.defineProperty(listbox, "scrollTop", { value: 10, writable: true });
    const insideEvent = fireEvent.wheel(options[0], { deltaY: 40 });
    expect(insideEvent).toBe(true);
    expect(listbox.scrollTop).toBe(10);

    // Wheel on popover header outside listbox forwards deltaY once.
    fireEvent.wheel(search, { deltaY: 40 });
    expect(listbox.scrollTop).toBe(50);

    // Keyboard navigation from search input selects "develop".
    await user.click(search);
    await user.keyboard("{ArrowDown}{Enter}");
    expect(onChange).toHaveBeenCalledWith("develop");
    expect(screen.queryByRole("listbox")).toBeNull();
  });
});
