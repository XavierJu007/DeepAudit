import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { toast } from "sonner";
import { AuditLogViewer } from "@/components/admin/AuditLogViewer";
import { DatabaseManager } from "@/components/database/DatabaseManager";
import i18n from "@/i18n";
import * as auditLogsApi from "@/shared/api/auditLogs";
import type { AuditLogPage, SecurityAuditLogItem } from "@/shared/api/auditLogs";
import { api, type RetentionExecuteResult, type RetentionPreviewResult } from "@/shared/api/database";

const authState = vi.hoisted(() => ({
  isAdmin: false,
  user: { id: "u-1", role: "member", email: "user@example.com", full_name: "Test User" },
}));

vi.mock("@/shared/context/AuthContext", () => ({
  useAuth: () => authState,
}));

const originalLocation = window.location;
const originalCreateObjectURLDescriptor = Object.getOwnPropertyDescriptor(URL, "createObjectURL");
const originalRevokeObjectURLDescriptor = Object.getOwnPropertyDescriptor(URL, "revokeObjectURL");

function makeHealth(overrides: Partial<Awaited<ReturnType<typeof api.checkDatabaseHealth>>> = {}) {
  return {
    status: "healthy" as const,
    database_connected: true,
    total_records: 1234,
    last_backup_date: "2026-06-01T00:00:00Z",
    issues: [],
    warnings: [],
    ...overrides,
  };
}

function makeStats(overrides: Partial<Awaited<ReturnType<typeof api.getDatabaseStats>>> = {}) {
  return {
    total_projects: 5,
    active_projects: 4,
    total_tasks: 20,
    completed_tasks: 16,
    pending_tasks: 1,
    running_tasks: 2,
    failed_tasks: 1,
    total_issues: 42,
    open_issues: 12,
    resolved_issues: 30,
    critical_issues: 2,
    high_issues: 10,
    medium_issues: 18,
    low_issues: 12,
    total_analyses: 9,
    total_members: 3,
    has_config: true,
    ...overrides,
  };
}

function makeAuditLog(overrides: Partial<SecurityAuditLogItem> = {}): SecurityAuditLogItem {
  return {
    id: "log-1",
    actor_id: "actor-1",
    actor_email: "admin@example.com",
    action: "auth.login",
    resource_type: "session",
    resource_id: "sess-123",
    status: "success",
    ip_address: "203.0.113.10",
    summary: "Administrator signed in",
    details: { method: "password", mfa: true },
    created_at: "2026-06-15T10:30:00Z",
    ...overrides,
  };
}

function makeLogPage(overrides: Partial<AuditLogPage> = {}): AuditLogPage {
  return {
    items: [makeAuditLog()],
    total: 1,
    skip: 0,
    limit: 50,
    ...overrides,
  };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function chooseSelectOption(
  user: ReturnType<typeof userEvent.setup>,
  ariaLabel: string,
  optionText: string | RegExp,
) {
  await user.click(screen.getByRole("combobox", { name: ariaLabel }));
  await user.click(await screen.findByRole("option", { name: optionText }));
}

function readBlobText(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ""));
    reader.onerror = () => reject(reader.error ?? new Error("Failed to read blob"));
    reader.readAsText(blob);
  });
}

function restoreUrlProperty(name: "createObjectURL" | "revokeObjectURL", descriptor?: PropertyDescriptor) {
  if (descriptor) {
    Object.defineProperty(URL, name, descriptor);
  } else {
    delete (URL as unknown as Record<string, unknown>)[name];
  }
}

beforeEach(async () => {
  await i18n.changeLanguage("en-US");
  authState.isAdmin = false;
  authState.user = { id: "u-1", role: "member", email: "user@example.com", full_name: "Test User" };
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.stubGlobal("location", originalLocation);
  restoreUrlProperty("createObjectURL", originalCreateObjectURLDescriptor);
  restoreUrlProperty("revokeObjectURL", originalRevokeObjectURLDescriptor);
});

describe("DatabaseManager", () => {
  it("shows loading spinners on mount, renders error fallbacks on failure, and recovers on refresh", async () => {
    const consoleErr = vi.spyOn(console, "error").mockImplementation(() => {});
    const healthPending = deferred<ReturnType<typeof makeHealth>>();
    const statsPending = deferred<ReturnType<typeof makeStats>>();
    const healthSpy = vi.spyOn(api, "checkDatabaseHealth").mockReturnValueOnce(healthPending.promise);
    const statsSpy = vi.spyOn(api, "getDatabaseStats").mockReturnValueOnce(statsPending.promise);

    const { container } = render(<DatabaseManager />);
    expect(container.querySelectorAll(".loading-spinner")).toHaveLength(2);
    const refreshButtons = screen.getAllByRole("button", { name: "Refresh" });
    expect(refreshButtons[0]).toBeDisabled();
    expect(refreshButtons[1]).toBeDisabled();

    healthPending.reject(new Error("health down"));
    statsPending.reject(new Error("stats down"));

    expect(await screen.findByText("Could not load health status")).toBeVisible();
    expect(await screen.findByText("Could not load statistics")).toBeVisible();
    expect(consoleErr).toHaveBeenCalledTimes(2);

    healthSpy.mockResolvedValueOnce(makeHealth());
    statsSpy.mockResolvedValueOnce(makeStats());

    const user = userEvent.setup();
    await user.click(screen.getAllByRole("button", { name: "Refresh" })[0]);
    await user.click(screen.getAllByRole("button", { name: "Refresh" })[1]);

    expect(await screen.findByText("1,234")).toBeVisible();
    expect(screen.getAllByText("Healthy")).toHaveLength(2);
    expect(screen.getByText("Active: 4")).toBeVisible();
    expect(screen.getByText("Completed: 16 In progress: 2")).toBeVisible();
    expect(screen.getByText("Open: 12 Resolved: 30")).toBeVisible();
    expect(screen.getByText("42")).toBeVisible();
  });

  it.each([
    {
      status: "warning" as const,
      connected: true,
      expectedStatusLabel: "Warning",
      expectedConnLabel: "Healthy",
      issues: [] as string[],
      warnings: ["Backup older than 14 days"],
    },
    {
      status: "error" as const,
      connected: false,
      expectedStatusLabel: "Error",
      expectedConnLabel: "Unhealthy",
      issues: ["Connection pool exhausted", "Orphaned task rows"],
      warnings: [],
    },
    {
      status: "degraded" as unknown as "healthy",
      connected: false,
      expectedStatusLabel: "Unknown",
      expectedConnLabel: "Unhealthy",
      issues: [],
      warnings: [],
    },
  ])(
    "renders health status=$status, connection=$connected, issues and warnings accurately",
    async ({ status, connected, expectedStatusLabel, expectedConnLabel, issues, warnings }) => {
      vi.spyOn(api, "checkDatabaseHealth").mockResolvedValue(
        makeHealth({ status, database_connected: connected, issues, warnings }),
      );
      vi.spyOn(api, "getDatabaseStats").mockResolvedValue(makeStats());

      render(<DatabaseManager />);

      expect(await screen.findByText(expectedStatusLabel)).toBeVisible();
      expect(screen.getByText(expectedConnLabel)).toBeVisible();

      if (issues.length > 0) {
        expect(screen.getByText("Issues found")).toBeVisible();
        for (const issue of issues) {
          expect(screen.getByText(issue)).toBeVisible();
        }
      } else {
        expect(screen.queryByText("Issues found")).toBeNull();
      }

      if (warnings.length > 0) {
        expect(screen.getByText("Warnings")).toBeVisible();
        for (const warning of warnings) {
          expect(screen.getByText(warning)).toBeVisible();
        }
      } else {
        expect(screen.queryByText("Warnings")).toBeNull();
      }
    },
  );

  it("exports backup JSON blob, downloads file, refreshes stats, and surfaces export errors", async () => {
    vi.spyOn(api, "checkDatabaseHealth").mockResolvedValue(makeHealth());
    const statsSpy = vi.spyOn(api, "getDatabaseStats").mockResolvedValue(makeStats());
    const exportPending = deferred<{ export_date: string; user_id: string; data: unknown }>();
    const exportSpy = vi.spyOn(api, "exportDatabase").mockReturnValueOnce(exportPending.promise);
    const toastSuccess = vi.spyOn(toast, "success");
    const toastError = vi.spyOn(toast, "error");

    let capturedBlob: Blob | null = null;
    const createObjectURL = vi.fn((blob: Blob) => {
      capturedBlob = blob;
      return "blob:shadowlens-export";
    });
    const revokeObjectURL = vi.fn();
    Object.defineProperty(URL, "createObjectURL", { value: createObjectURL, configurable: true });
    Object.defineProperty(URL, "revokeObjectURL", { value: revokeObjectURL, configurable: true });

    let downloadedName = "";
    let downloadedHref = "";
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(function (this: HTMLAnchorElement) {
        downloadedName = this.download;
        downloadedHref = this.href;
      });

    const user = userEvent.setup();
    render(<DatabaseManager />);
    await screen.findByText("1,234");

    await user.click(screen.getByRole("button", { name: "Export data" }));
    expect(screen.getByRole("button", { name: "Export data" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Import data" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Clear data" })).toBeDisabled();

    exportPending.resolve({
      export_date: "2026-06-15T12:00:00Z",
      user_id: "u-1",
      data: { projects: [{ id: "p1" }] },
    });

    await waitFor(() => expect(exportSpy).toHaveBeenCalledTimes(1));
    expect(await screen.findByText("Data exported")).toBeVisible();
    expect(screen.getByRole("button", { name: "Export data" })).toBeEnabled();
    expect(createObjectURL).toHaveBeenCalledTimes(1);
    expect(clickSpy).toHaveBeenCalledTimes(1);
    expect(downloadedName).toMatch(/^shadowlens-backup-\d{4}-\d{2}-\d{2}\.json$/);
    expect(downloadedHref).toBe("blob:shadowlens-export");
    expect(revokeObjectURL).toHaveBeenCalledWith("blob:shadowlens-export");
    expect(capturedBlob).not.toBeNull();
    const exportedJson = JSON.parse(await readBlobText(capturedBlob!));
    expect(exportedJson).toEqual({
      version: "1.0.0",
      export_date: "2026-06-15T12:00:00Z",
      data: { projects: [{ id: "p1" }] },
    });
    expect(toastSuccess).toHaveBeenCalledWith("Data exported");
    expect(statsSpy).toHaveBeenCalledTimes(2);

    exportSpy.mockRejectedValueOnce({ response: { data: { detail: "Export rate limited" } } });
    await user.click(screen.getByRole("button", { name: "Export data" }));
    expect(await screen.findByText("Export rate limited")).toBeVisible();
    expect(toastError).toHaveBeenCalledWith("Export rate limited");

    exportSpy.mockRejectedValueOnce({});
    await user.click(screen.getByRole("button", { name: "Export data" }));
    expect(await screen.findByText("Could not export data. Try again.")).toBeVisible();
    expect(toastError).toHaveBeenCalledWith("Could not export data. Try again.");
  });

  it("validates import file extension and 50 MB size boundary before calling import API", async () => {
    const healthSpy = vi.spyOn(api, "checkDatabaseHealth").mockResolvedValue(makeHealth());
    const statsSpy = vi.spyOn(api, "getDatabaseStats").mockResolvedValue(makeStats());
    const importSpy = vi.spyOn(api, "importDatabase").mockResolvedValue({
      message: "ok",
      imported: { projects: 1, tasks: 0, issues: 0, analyses: 0, config: 0 },
    });
    const toastError = vi.spyOn(toast, "error");
    const reloadSpy = vi.fn();
    vi.stubGlobal("location", { ...originalLocation, reload: reloadSpy });

    const user = userEvent.setup({ applyAccept: false });
    const { container } = render(<DatabaseManager />);
    await screen.findByText("1,234");

    const fileInput = container.querySelector("#import-file") as HTMLInputElement;
    const importBtn = screen.getByRole("button", { name: "Import data" });
    const inputClickSpy = vi.spyOn(fileInput, "click");
    await user.click(importBtn);
    expect(inputClickSpy).toHaveBeenCalledTimes(1);

    // Empty change event with no selected file does nothing
    fireEvent.change(fileInput, { target: { files: [] } });
    expect(importSpy).not.toHaveBeenCalled();

    // Rejects non-JSON files
    const textFile = new File(["hello"], "backup.txt", { type: "text/plain" });
    await user.upload(fileInput, textFile);
    expect(toastError).toHaveBeenCalledWith("Select a JSON file");
    expect(importSpy).not.toHaveBeenCalled();
    expect(fileInput.value).toBe("");

    // Rejects files > 50 MB
    const oversizedFile = new File(["{}"], "oversized.json", { type: "application/json" });
    Object.defineProperty(oversizedFile, "size", { value: 50 * 1024 * 1024 + 1 });
    await user.upload(fileInput, oversizedFile);
    expect(toastError).toHaveBeenCalledWith("File size must be 50 MB or less");
    expect(importSpy).not.toHaveBeenCalled();
    expect(fileInput.value).toBe("");

    // Allows exact 50 MB boundary
    const boundaryFile = new File(["{}"], "exact50mb.json", { type: "application/json" });
    Object.defineProperty(boundaryFile, "size", { value: 50 * 1024 * 1024 });
    await user.upload(fileInput, boundaryFile);
    expect(await screen.findByText("Import complete: 1 projects")).toBeVisible();
    expect(importSpy).toHaveBeenCalledWith(boundaryFile);
    await waitFor(() => expect(healthSpy).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(statsSpy).toHaveBeenCalledTimes(2));
  });

  it("imports valid backup, displays summary, refreshes health/stats, schedules reload, and handles import errors", async () => {
    vi.useFakeTimers();
    const healthSpy = vi.spyOn(api, "checkDatabaseHealth").mockResolvedValue(makeHealth());
    const statsSpy = vi.spyOn(api, "getDatabaseStats").mockResolvedValue(makeStats());
    const importSpy = vi
      .spyOn(api, "importDatabase")
      .mockResolvedValueOnce({
        message: "ok",
        imported: { projects: 2, tasks: 3, issues: 0, analyses: 1, config: 1 },
      })
      .mockRejectedValueOnce({ response: { data: { detail: "Corrupt backup schema" } } })
      .mockRejectedValueOnce({});

    const toastSuccess = vi.spyOn(toast, "success");
    const toastError = vi.spyOn(toast, "error");
    const reloadSpy = vi.fn();
    vi.stubGlobal("location", { ...originalLocation, reload: reloadSpy });

    const { container } = render(<DatabaseManager />);
    await act(async () => {
      await Promise.resolve();
    });

    const fileInput = container.querySelector("#import-file") as HTMLInputElement;
    const validFile = new File(['{"version":"1.0.0"}'], "backup.json", { type: "application/json" });

    await act(async () => {
      fireEvent.change(fileInput, { target: { files: [validFile] } });
      await Promise.resolve();
    });

    expect(importSpy).toHaveBeenCalledWith(validFile);
    const expectedSummary = "Import complete: 2 projects、3 tasks、1 analyses、User settings";
    expect(toastSuccess).toHaveBeenCalledWith(expectedSummary);
    expect(screen.getByText(expectedSummary)).toBeVisible();
    expect(statsSpy).toHaveBeenCalledTimes(2);
    expect(healthSpy).toHaveBeenCalledTimes(2);

    act(() => {
      vi.advanceTimersByTime(1999);
    });
    expect(reloadSpy).not.toHaveBeenCalled();

    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(reloadSpy).toHaveBeenCalledTimes(1);

    // Error with server detail
    await act(async () => {
      fireEvent.change(fileInput, { target: { files: [validFile] } });
      await Promise.resolve();
    });
    expect(toastError).toHaveBeenCalledWith("Corrupt backup schema");
    expect(screen.getByText("Corrupt backup schema")).toBeVisible();

    // Error fallback message
    await act(async () => {
      fireEvent.change(fileInput, { target: { files: [validFile] } });
      await Promise.resolve();
    });
    expect(toastError).toHaveBeenCalledWith("Could not import data. Check the file format.");
    expect(screen.getByText("Could not import data. Check the file format.")).toBeVisible();
  });

  it("enforces double confirmation before clearing database and handles clear success and failure", async () => {
    vi.useFakeTimers();
    const healthSpy = vi.spyOn(api, "checkDatabaseHealth").mockResolvedValue(makeHealth());
    const statsSpy = vi.spyOn(api, "getDatabaseStats").mockResolvedValue(makeStats());
    const clearSpy = vi
      .spyOn(api, "clearDatabase")
      .mockResolvedValueOnce({
        message: "cleared",
        deleted: { projects: 1, tasks: 4, issues: 5, analyses: 0, config: 1 },
      })
      .mockRejectedValueOnce({ message: "Database locked" });

    const confirmSpy = vi.spyOn(window, "confirm");
    const toastSuccess = vi.spyOn(toast, "success");
    const toastError = vi.spyOn(toast, "error");
    const reloadSpy = vi.fn();
    vi.stubGlobal("location", { ...originalLocation, reload: reloadSpy });

    render(<DatabaseManager />);
    await act(async () => {
      await Promise.resolve();
    });

    const clearBtn = screen.getByRole("button", { name: "Clear data" });

    // Cancel at first confirmation
    confirmSpy.mockReturnValueOnce(false);
    fireEvent.click(clearBtn);
    expect(confirmSpy).toHaveBeenCalledTimes(1);
    expect(clearSpy).not.toHaveBeenCalled();

    // Accept first, cancel second confirmation
    confirmSpy.mockReturnValueOnce(true).mockReturnValueOnce(false);
    fireEvent.click(clearBtn);
    expect(confirmSpy).toHaveBeenCalledTimes(3);
    expect(clearSpy).not.toHaveBeenCalled();

    // Accept both confirmations -> clears and schedules reload
    confirmSpy.mockReturnValueOnce(true).mockReturnValueOnce(true);
    await act(async () => {
      fireEvent.click(clearBtn);
      await Promise.resolve();
    });

    expect(clearSpy).toHaveBeenCalledTimes(1);
    const expectedMsg = "Data cleared. Deleted: 1 projects、4 tasks、5 issues、User settings";
    expect(toastSuccess).toHaveBeenCalledWith(expectedMsg);
    expect(screen.getByText(expectedMsg)).toBeVisible();
    expect(healthSpy).toHaveBeenCalledTimes(2);
    expect(statsSpy).toHaveBeenCalledTimes(2);

    act(() => {
      vi.advanceTimersByTime(2000);
    });
    expect(reloadSpy).toHaveBeenCalledTimes(1);

    // Clear API failure
    confirmSpy.mockReturnValueOnce(true).mockReturnValueOnce(true);
    await act(async () => {
      fireEvent.click(clearBtn);
      await Promise.resolve();
    });
    expect(toastError).toHaveBeenCalledWith("Database locked");
    expect(screen.getByText("Database locked")).toBeVisible();
  });

  it("hides retention policy controls for non-admins and validates bounds for admins", async () => {
    vi.spyOn(api, "checkDatabaseHealth").mockResolvedValue(makeHealth());
    vi.spyOn(api, "getDatabaseStats").mockResolvedValue(makeStats());
    const previewSpy = vi.spyOn(api, "previewRetention").mockResolvedValue({
      audit_tasks: 0,
      agent_tasks: 0,
      recycle_bin_projects: 0,
      audit_logs: 0,
      total: 0,
      thresholds: { task_days: 30, recycle_bin_days: null, audit_log_days: null },
    });

    authState.isAdmin = false;
    const { unmount } = render(<DatabaseManager />);
    await screen.findByText("1,234");
    expect(screen.queryByText("Data retention & cleanup")).toBeNull();
    unmount();

    authState.isAdmin = true;
    const user = userEvent.setup();
    render(<DatabaseManager />);
    await screen.findByText("Data retention & cleanup");

    const taskInput = screen.getByLabelText("Terminal tasks (days)");
    const recycleInput = screen.getByLabelText("Recycle bin projects (days)");
    const auditInput = screen.getByLabelText("Security audit logs (days)");
    const previewBtn = screen.getByRole("button", { name: "Preview cleanup" });
    const runBtn = screen.getByRole("button", { name: "Run cleanup" });

    // Task days below min 7
    fireEvent.change(taskInput, { target: { value: "6" } });
    await user.click(previewBtn);
    expect(screen.getByRole("alert")).toHaveTextContent("Enter an integer between 7 and 3650, or leave blank to skip.");
    expect(previewSpy).not.toHaveBeenCalled();

    // Non-integer rejected
    fireEvent.change(taskInput, { target: { value: "12.5" } });
    await user.click(runBtn);
    expect(screen.getByRole("alert")).toHaveTextContent("Enter an integer between 7 and 3650, or leave blank to skip.");
    expect(screen.queryByRole("alertdialog")).toBeNull();

    // Recycle bin days below min 1
    fireEvent.change(taskInput, { target: { value: "90" } });
    fireEvent.change(recycleInput, { target: { value: "0" } });
    await user.click(previewBtn);
    expect(screen.getByRole("alert")).toHaveTextContent("Enter an integer between 1 and 3650, or leave blank to skip.");

    // Audit log days above max 3650
    fireEvent.change(recycleInput, { target: { value: "30" } });
    fireEvent.change(auditInput, { target: { value: "3651" } });
    await user.click(previewBtn);
    expect(screen.getByRole("alert")).toHaveTextContent("Enter an integer between 7 and 3650, or leave blank to skip.");

    // All blank requires at least one threshold
    fireEvent.change(taskInput, { target: { value: "" } });
    fireEvent.change(recycleInput, { target: { value: "" } });
    fireEvent.change(auditInput, { target: { value: "" } });
    await user.click(previewBtn);
    expect(screen.getByRole("alert")).toHaveTextContent("Specify at least one retention threshold.");

    // Editing clears error and partial thresholds send null for skipped fields
    fireEvent.change(taskInput, { target: { value: "30" } });
    expect(screen.queryByRole("alert")).toBeNull();

    await user.click(previewBtn);
    await waitFor(() =>
      expect(previewSpy).toHaveBeenCalledWith({
        task_days: 30,
        recycle_bin_days: null,
        audit_log_days: null,
      }),
    );
    expect(await screen.findByText("No records match the current retention thresholds.")).toBeVisible();
  });

  it("previews and executes retention cleanup with confirmation dialog and handles API errors", async () => {
    authState.isAdmin = true;
    const healthSpy = vi.spyOn(api, "checkDatabaseHealth").mockResolvedValue(makeHealth());
    const statsSpy = vi.spyOn(api, "getDatabaseStats").mockResolvedValue(makeStats());
    const previewResult: RetentionPreviewResult = {
      audit_tasks: 4,
      agent_tasks: 2,
      recycle_bin_projects: 1,
      audit_logs: 5,
      total: 12,
      thresholds: { task_days: 90, recycle_bin_days: 30, audit_log_days: 180 },
    };
    const executeResult: RetentionExecuteResult = {
      deleted: { audit_tasks: 4, agent_tasks: 2, recycle_bin_projects: 1, audit_logs: 5 },
      total_deleted: 12,
      thresholds: { task_days: 90, recycle_bin_days: 30, audit_log_days: 180 },
    };

    const previewPending = deferred<RetentionPreviewResult>();
    const previewSpy = vi
      .spyOn(api, "previewRetention")
      .mockReturnValueOnce(previewPending.promise)
      .mockRejectedValueOnce({ response: { data: { detail: "Retention preview denied" } } });
    const executeSpy = vi
      .spyOn(api, "executeRetention")
      .mockResolvedValueOnce(executeResult)
      .mockRejectedValueOnce({});

    const toastSuccess = vi.spyOn(toast, "success");
    const toastError = vi.spyOn(toast, "error");

    const user = userEvent.setup();
    render(<DatabaseManager />);
    await screen.findByText("Data retention & cleanup");

    await user.click(screen.getByRole("button", { name: "Preview cleanup" }));
    expect(screen.getByRole("button", { name: "Previewing…" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Run cleanup" })).toBeDisabled();

    previewPending.resolve(previewResult);

    expect(await screen.findByText("Total records: 12")).toBeVisible();
    expect(screen.getByText("Audit tasks")).toBeVisible();
    expect(screen.getByText("Agent tasks")).toBeVisible();
    expect(screen.getByText("Recycle bin projects")).toBeVisible();
    expect(screen.getByText("Audit logs")).toBeVisible();

    // Open confirm dialog, cancel first, then reopen and execute
    await user.click(screen.getByRole("button", { name: "Run cleanup" }));
    const dialog = within(await screen.findByRole("alertdialog"));
    expect(dialog.getByText(/Total records: 12/)).toBeVisible();
    await user.click(dialog.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(executeSpy).not.toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: "Run cleanup" }));
    await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Confirm cleanup" }));

    await waitFor(() =>
      expect(executeSpy).toHaveBeenCalledWith({
        task_days: 90,
        recycle_bin_days: 30,
        audit_log_days: 180,
      }),
    );
    expect(toastSuccess).toHaveBeenCalledWith("Cleanup complete. Removed 12 records.");
    expect(screen.getByText("Cleanup complete. Removed 12 records.")).toBeVisible();
    expect(screen.queryByText("Eligible records to remove")).toBeNull();
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(statsSpy).toHaveBeenCalledTimes(2);
    expect(healthSpy).toHaveBeenCalledTimes(2);

    // Changing input clears execution banner; preview error displays server detail
    fireEvent.change(screen.getByLabelText("Terminal tasks (days)"), { target: { value: "60" } });
    expect(screen.queryByText("Cleanup complete. Removed 12 records.")).toBeNull();

    await user.click(screen.getByRole("button", { name: "Preview cleanup" }));
    expect(await screen.findByText("Retention preview denied")).toBeVisible();
    expect(toastError).toHaveBeenCalledWith("Retention preview denied");
    expect(previewSpy).toHaveBeenCalledTimes(2);

    // Execute fallback error closes dialog and reports failure
    await user.click(screen.getByRole("button", { name: "Run cleanup" }));
    await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Confirm cleanup" }));
    expect(await screen.findByText("Could not execute data retention cleanup.")).toBeVisible();
    expect(toastError).toHaveBeenCalledWith("Could not execute data retention cleanup.");
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });
});

describe("AuditLogViewer", () => {
  it("renders loading status, error alert with retry recovery, and empty state", async () => {
    const firstLoad = deferred<AuditLogPage>();
    const getLogsSpy = vi
      .spyOn(auditLogsApi, "getAuditLogs")
      .mockReturnValueOnce(firstLoad.promise)
      .mockResolvedValueOnce(makeLogPage({ items: [], total: 0 }))
      .mockResolvedValueOnce(
        makeLogPage({
          items: [makeAuditLog({ id: "log-rec", summary: "Recovered event" })],
          total: 1,
        }),
      );

    render(<AuditLogViewer />);
    expect(screen.getByRole("status")).toHaveTextContent("Loading…");
    expect(screen.getByRole("button", { name: "Refresh" })).toBeDisabled();

    firstLoad.reject(new Error("Network error"));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Could not load audit logs");
    expect(screen.queryByText(/events$/)).toBeNull();

    const user = userEvent.setup();
    await user.click(within(alert).getByRole("button", { name: "Retry" }));

    expect(await screen.findByRole("status")).toHaveTextContent("No matching audit events");
    expect(screen.getByText("0 events")).toBeVisible();
    expect(screen.queryByRole("table")).toBeNull();
    expect(screen.queryByRole("navigation", { name: "pagination" })).toBeNull();

    await user.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("Recovered event")).toBeVisible();
    expect(screen.getByText("1 events")).toBeVisible();
    expect(getLogsSpy).toHaveBeenCalledTimes(3);
  });

  it("renders actor fallback, resource metadata, and status variants accurately", async () => {
    vi.spyOn(auditLogsApi, "getAuditLogs").mockResolvedValue(
      makeLogPage({
        total: 3,
        items: [
          makeAuditLog({
            id: "l1",
            actor_email: "sec@example.com",
            action: "auth.login",
            resource_type: "session",
            resource_id: "sess-1",
            status: "success",
            summary: "Signed in via password",
          }),
          makeAuditLog({
            id: "l2",
            actor_email: null,
            action: "retention.run",
            resource_type: "database",
            resource_id: null,
            status: "failure",
            summary: "Retention lock timeout",
          }),
          makeAuditLog({
            id: "l3",
            actor_email: "ops@example.com",
            action: "task.create",
            resource_type: "task",
            resource_id: "task-9",
            status: "queued",
            summary: "Task queued",
          }),
        ],
      }),
    );

    render(<AuditLogViewer />);
    await screen.findByText("Signed in via password");

    expect(screen.getByText("3 events")).toBeVisible();
    expect(screen.getByText("sec@example.com")).toBeVisible();
    expect(screen.getByText("System")).toBeVisible();
    expect(screen.getByText("sess-1")).toBeVisible();
    expect(screen.getByText("Success")).toBeVisible();
    expect(screen.getByText("Failure")).toBeVisible();
    expect(screen.getByText("queued")).toBeVisible();
  });

  it("filters by action, status, days and resets page to 1", async () => {
    const getLogsSpy = vi
      .spyOn(auditLogsApi, "getAuditLogs")
      .mockImplementation(async (params = {}) =>
        makeLogPage({
          total: 120,
          skip: params.skip ?? 0,
          limit: params.limit ?? 50,
          items: [
            makeAuditLog({
              id: `row-${params.skip ?? 0}`,
              summary: `summary:${params.action ?? "all"}:${params.status ?? "all"}:${params.days ?? "all"}:${params.skip ?? 0}`,
            }),
          ],
        }),
      );

    const user = userEvent.setup();
    render(<AuditLogViewer />);
    await screen.findByText("summary:all:all:all:0");

    expect(getLogsSpy).toHaveBeenLastCalledWith({
      skip: 0,
      limit: 50,
      action: undefined,
      status: undefined,
      search: undefined,
      days: undefined,
    });

    // Advance to page 2 first so filter page-reset behavior is verified
    await user.click(screen.getByRole("button", { name: "Next" }));
    await screen.findByText("summary:all:all:all:50");
    expect(screen.getByText("Page 2 of 3")).toBeVisible();

    await chooseSelectOption(user, "Action", "auth.login");
    await screen.findByText("summary:auth.login:all:all:0");
    expect(getLogsSpy).toHaveBeenLastCalledWith({
      skip: 0,
      limit: 50,
      action: "auth.login",
      status: undefined,
      search: undefined,
      days: undefined,
    });

    await chooseSelectOption(user, "Status", "Failure");
    await screen.findByText("summary:auth.login:failure:all:0");
    expect(getLogsSpy).toHaveBeenLastCalledWith({
      skip: 0,
      limit: 50,
      action: "auth.login",
      status: "failure",
      search: undefined,
      days: undefined,
    });

    await chooseSelectOption(user, "Time", "Last 7 days");
    await screen.findByText("summary:auth.login:failure:7:0");
    expect(getLogsSpy).toHaveBeenLastCalledWith({
      skip: 0,
      limit: 50,
      action: "auth.login",
      status: "failure",
      search: undefined,
      days: 7,
    });

    // Reset back to All options
    await chooseSelectOption(user, "Action", "All actions");
    await screen.findByText("summary:all:failure:7:0");
    await chooseSelectOption(user, "Status", "All statuses");
    await screen.findByText("summary:all:all:7:0");
    await chooseSelectOption(user, "Time", "All time");
    await screen.findByText("summary:all:all:all:0");
    expect(getLogsSpy).toHaveBeenLastCalledWith({
      skip: 0,
      limit: 50,
      action: undefined,
      status: undefined,
      search: undefined,
      days: undefined,
    });
  });

  it("debounces trimmed search queries by 300ms before calling getAuditLogs", async () => {
    vi.useFakeTimers();
    const getLogsSpy = vi.spyOn(auditLogsApi, "getAuditLogs").mockResolvedValue(makeLogPage());

    render(<AuditLogViewer />);
    await act(async () => {
      await Promise.resolve();
    });
    expect(getLogsSpy).toHaveBeenCalledTimes(1);

    const searchBox = screen.getByRole("searchbox", {
      name: "Search actor, action, resource, or summary",
    });

    fireEvent.change(searchBox, { target: { value: "  user.delete  " } });

    act(() => {
      vi.advanceTimersByTime(299);
    });
    expect(getLogsSpy).toHaveBeenCalledTimes(1);

    await act(async () => {
      vi.advanceTimersByTime(1);
      await Promise.resolve();
    });
    expect(getLogsSpy).toHaveBeenCalledTimes(2);
    expect(getLogsSpy).toHaveBeenLastCalledWith({
      skip: 0,
      limit: 50,
      action: undefined,
      status: undefined,
      search: "user.delete",
      days: undefined,
    });
  });

  it("paginates through pages, hides pagination at <= 50 items, and clamps out-of-range page when total shrinks", async () => {
    let totalCount = 120;
    const getLogsSpy = vi.spyOn(auditLogsApi, "getAuditLogs").mockImplementation(async (params = {}) =>
      makeLogPage({
        total: totalCount,
        skip: params.skip ?? 0,
        limit: params.limit ?? 50,
        items: [makeAuditLog({ id: `p-${params.skip ?? 0}`, summary: `skip=${params.skip ?? 0}` })],
      }),
    );

    const user = userEvent.setup();
    render(<AuditLogViewer />);
    await screen.findByText("skip=0");

    const prevBtn = () => screen.getByRole("button", { name: "Previous" });
    const nextBtn = () => screen.getByRole("button", { name: "Next" });

    expect(screen.getByText("Page 1 of 3")).toBeVisible();
    expect(prevBtn()).toBeDisabled();
    expect(nextBtn()).toBeEnabled();

    await user.click(nextBtn());
    expect(await screen.findByText("Page 2 of 3")).toBeVisible();
    expect(prevBtn()).toBeEnabled();
    expect(nextBtn()).toBeEnabled();

    await user.click(nextBtn());
    expect(await screen.findByText("Page 3 of 3")).toBeVisible();
    expect(nextBtn()).toBeDisabled();

    await user.click(prevBtn());
    expect(await screen.findByText("Page 2 of 3")).toBeVisible();

    await user.click(nextBtn());
    expect(await screen.findByText("Page 3 of 3")).toBeVisible();

    // Backend total shrinks from 120 (3 pages) to 60 (2 pages) on refresh -> clamps to page 2
    totalCount = 60;
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("Page 2 of 2")).toBeVisible();
    expect(getLogsSpy).toHaveBeenLastCalledWith(expect.objectContaining({ skip: 50, limit: 50 }));

    // When total shrinks to <= 50, pagination disappears
    totalCount = 50;
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("50 events")).toBeVisible();
    expect(screen.queryByRole("navigation", { name: "pagination" })).toBeNull();
  });

  it("expands and collapses the detail drawer row with JSON details and empty-detail fallbacks", async () => {
    vi.spyOn(auditLogsApi, "getAuditLogs").mockResolvedValue(
      makeLogPage({
        total: 2,
        items: [
          makeAuditLog({
            id: "detail-full",
            actor_id: "u-admin-1",
            resource_id: "proj-77",
            ip_address: "198.51.100.42",
            summary: "Updated project config",
            details: { changed_fields: ["branch", "webhook"], retries: 2 },
          }),
          makeAuditLog({
            id: "detail-empty",
            actor_id: null,
            actor_email: null,
            resource_id: null,
            ip_address: null,
            summary: "Background maintenance",
            details: {},
          }),
        ],
      }),
    );

    const user = userEvent.setup();
    render(<AuditLogViewer />);
    await screen.findByText("Updated project config");

    const viewButtons = screen.getAllByRole("button", { name: "View details" });
    expect(viewButtons).toHaveLength(2);
    expect(viewButtons[0]).toHaveAttribute("aria-expanded", "false");

    // Expand first row
    await user.click(viewButtons[0]);
    const hideBtn = screen.getByRole("button", { name: "Hide details" });
    expect(hideBtn).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByText("198.51.100.42")).toBeVisible();
    expect(screen.getByText("u-admin-1")).toBeVisible();
    expect(screen.getAllByText("proj-77").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText(/"changed_fields": \[/)).toBeVisible();
    expect(screen.getByText(/"retries": 2/)).toBeVisible();

    // Expand second row -> automatically switches away from first row and renders fallbacks
    await user.click(screen.getByRole("button", { name: "View details" }));
    expect(screen.queryByText("198.51.100.42")).toBeNull();
    expect(screen.getByText("No additional details recorded.")).toBeVisible();
    expect(screen.getAllByText("—")).toHaveLength(3);

    // Collapse second row
    await user.click(screen.getByRole("button", { name: "Hide details" }));
    expect(screen.queryByText("No additional details recorded.")).toBeNull();
    expect(screen.getAllByRole("button", { name: "View details" })).toHaveLength(2);
  });
});
