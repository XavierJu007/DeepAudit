import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock } from "vitest";
import i18n from "@/i18n";
import type { AuditIssue, AuditTask, CodeAnalysisResult } from "@/shared/types";

vi.mock("../serverClient", () => ({
  apiClient: {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    patch: vi.fn(),
    delete: vi.fn(),
  },
}));

vi.mock("@/shared/utils/utils", () => ({
  downloadBlob: vi.fn(),
}));

vi.mock("@/shared/config/database", () => ({
  api: {
    exportTaskReportMarkdown: vi.fn(),
    exportTaskReportPDF: vi.fn(),
    exportInstantReportPDF: vi.fn(),
  },
}));

import { api } from "@/shared/config/database";
import { downloadBlob } from "@/shared/utils/utils";
import { apiClient } from "../serverClient";
import {
  deleteProjectSuppression,
  getGovernanceOverview,
  getProjectHealthTrend,
  getProjectReachableSca,
  getProjectSuppressions,
  upsertProjectSuppression,
} from "../governance";
import {
  deleteVulnDbBundle,
  getVulnDbCves,
  getVulnDbPatterns,
  getVulnDbStats,
  importVulnDbBundle,
} from "../vulnDb";
import {
  buildWebhookCallbackUrl,
  createProjectAlertChannel,
  createProjectSchedule,
  createProjectWebhook,
  deleteProjectAlertChannel,
  deleteProjectSchedule,
  deleteProjectWebhook,
  exportProjectSbom,
  getProjectAlertChannels,
  getProjectSchedules,
  getProjectWebhooks,
  runProjectScheduleNow,
  runTaskPrReview,
  testProjectAlertChannel,
  updateProjectAlertChannel,
  updateProjectSchedule,
  updateProjectWebhook,
} from "../automation";
import {
  MEMORY_DAYS_OPTIONS,
  REMEMBER_FP_STATUSES,
  createProjectTestProfile,
  deleteProjectTestProfile,
  exportTaskPatch,
  getProjectTestProfiles,
  getProjectVerificationRuns,
  getTaskControlEvents,
  sendTaskControl,
  verifyDualProof,
  verifyProjectPatch,
} from "../researchWorkbench";
import {
  cleanupManagedSandboxes,
  getBenchmarkComparison,
  getBenchmarkLabRuns,
  getTaskTelemetryHeatmap,
  runOfflineBenchmark,
} from "../observabilityLab";
import {
  exportInstantToJSON,
  exportInstantToPDF,
  exportToJSON,
  exportToMarkdown,
  exportToPDF,
} from "@/features/reports/services/reportExport";

const mockedGet = apiClient.get as Mock;
const mockedPost = apiClient.post as Mock;
const mockedPatch = apiClient.patch as Mock;
const mockedDelete = apiClient.delete as Mock;
const mockedDownloadBlob = downloadBlob as Mock;
const mockedExportMarkdown = api.exportTaskReportMarkdown as Mock;
const mockedExportTaskPdf = api.exportTaskReportPDF as Mock;
const mockedExportInstantPdf = api.exportInstantReportPDF as Mock;

const SPECIAL_ID = "proj/a b?c#d&e=1";
const ENCODED_SPECIAL_ID = encodeURIComponent(SPECIAL_ID);
const SPECIAL_SUB_ID = "item/2+3%4?x";
const ENCODED_SPECIAL_SUB_ID = encodeURIComponent(SPECIAL_SUB_ID);

async function readBlobText(blob: Blob): Promise<string> {
  if (typeof blob.text === "function") {
    return blob.text();
  }
  return new Response(blob).text();
}

describe("governance API", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("getGovernanceOverview sends GET with optional AbortSignal and propagates errors", async () => {
    const controller = new AbortController();
    const overview = {
      total_projects: 3,
      active_findings: 12,
      suppressed_findings: 4,
      suppression_reduction_pct: 25,
      by_domain: { security: 10, performance: 2, reliability: 0 },
      by_severity: { critical: 2, high: 5, medium: 5 },
      reachable_sca_summary: {
        total_dependencies: 40,
        total_vulnerabilities: 6,
        reachable_confirmed: 2,
        imported_only: 1,
        unreachable_dependency: 3,
        projects_with_sca: 2,
      },
      top_priority_findings: [],
    };
    mockedGet.mockResolvedValueOnce({ data: overview });

    await expect(getGovernanceOverview(controller.signal)).resolves.toEqual(overview);
    expect(mockedGet).toHaveBeenCalledWith("/projects/overview/governance", {
      signal: controller.signal,
    });

    mockedGet.mockResolvedValueOnce({ data: overview });
    await getGovernanceOverview();
    expect(mockedGet).toHaveBeenLastCalledWith("/projects/overview/governance", {
      signal: undefined,
    });

    mockedGet.mockRejectedValueOnce(new Error("502 Bad Gateway"));
    await expect(getGovernanceOverview()).rejects.toThrow("502 Bad Gateway");
  });

  it("getProjectSuppressions encodes projectId, defaults active_only=false, and forwards signal", async () => {
    const controller = new AbortController();
    const response = { project_id: SPECIAL_ID, items: [], total: 0 };
    mockedGet.mockResolvedValueOnce({ data: response });

    await expect(getProjectSuppressions(SPECIAL_ID)).resolves.toEqual(response);
    expect(mockedGet).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/suppressions`,
      { params: { active_only: false }, signal: undefined },
    );

    mockedGet.mockResolvedValueOnce({ data: response });
    await getProjectSuppressions(SPECIAL_ID, true, controller.signal);
    expect(mockedGet).toHaveBeenLastCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/suppressions`,
      { params: { active_only: true }, signal: controller.signal },
    );

    mockedGet.mockRejectedValueOnce(new Error("403 Forbidden"));
    await expect(getProjectSuppressions(SPECIAL_ID)).rejects.toThrow("403 Forbidden");
  });

  it("upsertProjectSuppression posts payload to encoded project URL and propagates errors", async () => {
    const payload = {
      fingerprint: "fp-123",
      task_id: "task-1",
      finding_id: "finding-1",
      status: "accepted_risk" as const,
      reason: "mitigated by WAF",
      expires_at: null,
      finding_title: "Reflected XSS",
      file_path: "src/app.ts",
      rule_type: "xss",
      issue_domain: "security" as const,
    };
    const created = {
      id: "rule-1",
      project_id: SPECIAL_ID,
      ...payload,
      created_by: "user-1",
      created_at: "2027-01-01T00:00:00Z",
      updated_at: "2027-01-01T00:00:00Z",
    };
    mockedPost.mockResolvedValueOnce({ data: created });

    await expect(upsertProjectSuppression(SPECIAL_ID, payload)).resolves.toEqual(created);
    expect(mockedPost).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/suppressions`,
      payload,
    );

    mockedPost.mockRejectedValueOnce(new Error("422 Unprocessable Entity"));
    await expect(upsertProjectSuppression(SPECIAL_ID, payload)).rejects.toThrow(
      "422 Unprocessable Entity",
    );
  });

  it("deleteProjectSuppression encodes both projectId and ruleId", async () => {
    const deleted = { deleted: true, id: SPECIAL_SUB_ID };
    mockedDelete.mockResolvedValueOnce({ data: deleted });

    await expect(deleteProjectSuppression(SPECIAL_ID, SPECIAL_SUB_ID)).resolves.toEqual(deleted);
    expect(mockedDelete).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/suppressions/${ENCODED_SPECIAL_SUB_ID}`,
    );

    mockedDelete.mockRejectedValueOnce(new Error("404 Not Found"));
    await expect(deleteProjectSuppression(SPECIAL_ID, SPECIAL_SUB_ID)).rejects.toThrow(
      "404 Not Found",
    );
  });

  it("getProjectHealthTrend uses default limit=20, supports custom limit and signal", async () => {
    const controller = new AbortController();
    const trend = { project_id: SPECIAL_ID, points: [] };
    mockedGet.mockResolvedValueOnce({ data: trend });

    await expect(getProjectHealthTrend(SPECIAL_ID)).resolves.toEqual(trend);
    expect(mockedGet).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/health-trend`,
      { params: { limit: 20 }, signal: undefined },
    );

    mockedGet.mockResolvedValueOnce({ data: trend });
    await getProjectHealthTrend(SPECIAL_ID, 7, controller.signal);
    expect(mockedGet).toHaveBeenLastCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/health-trend`,
      { params: { limit: 7 }, signal: controller.signal },
    );

    mockedGet.mockRejectedValueOnce(new Error("Timeout"));
    await expect(getProjectHealthTrend(SPECIAL_ID)).rejects.toThrow("Timeout");
  });

  it("getProjectReachableSca defaults online_osv=false and forwards explicit flag and signal", async () => {
    const controller = new AbortController();
    const sca = {
      project_id: SPECIAL_ID,
      summary: {
        total_dependencies: 10,
        total_vulnerabilities: 1,
        reachable_confirmed: 1,
        imported_only: 0,
        unreachable_dependency: 0,
        noise_reduction_pct: 0,
        source_files_scanned: 15,
      },
      findings: [],
    };
    mockedGet.mockResolvedValueOnce({ data: sca });

    await expect(getProjectReachableSca(SPECIAL_ID)).resolves.toEqual(sca);
    expect(mockedGet).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/reachable-sca`,
      { params: { online_osv: false }, signal: undefined },
    );

    mockedGet.mockResolvedValueOnce({ data: sca });
    await getProjectReachableSca(SPECIAL_ID, true, controller.signal);
    expect(mockedGet).toHaveBeenLastCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/reachable-sca`,
      { params: { online_osv: true }, signal: controller.signal },
    );

    mockedGet.mockRejectedValueOnce(new Error("Network error"));
    await expect(getProjectReachableSca(SPECIAL_ID)).rejects.toThrow("Network error");
  });
});

describe("vulnDb API", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("getVulnDbStats fetches /vuln-db/stats and propagates errors", async () => {
    const stats = {
      total_patterns: 10,
      builtin_patterns: 8,
      pack_patterns: 2,
      total_cves: 5,
      builtin_cves: 3,
      imported_cves: 2,
      languages: ["python"],
      ecosystems: ["pypi"],
      categories: ["injection"],
      bundles: [],
    };
    mockedGet.mockResolvedValueOnce({ data: stats });
    await expect(getVulnDbStats()).resolves.toEqual(stats);
    expect(mockedGet).toHaveBeenCalledWith("/vuln-db/stats");

    mockedGet.mockRejectedValueOnce(new Error("stats failed"));
    await expect(getVulnDbStats()).rejects.toThrow("stats failed");
  });

  it("getVulnDbPatterns compacts undefined/null/empty params while preserving 0", async () => {
    const list = { total: 0, items: [] };
    mockedGet.mockResolvedValueOnce({ data: list });
    await expect(getVulnDbPatterns()).resolves.toEqual(list);
    expect(mockedGet).toHaveBeenCalledWith("/vuln-db/patterns", { params: undefined });

    mockedGet.mockResolvedValueOnce({ data: list });
    await getVulnDbPatterns({
      q: "",
      language: undefined,
      cwe: null as unknown as string,
      severity: "",
    });
    expect(mockedGet).toHaveBeenLastCalledWith("/vuln-db/patterns", { params: undefined });

    mockedGet.mockResolvedValueOnce({ data: list });
    await getVulnDbPatterns({
      q: "sqli",
      language: "python",
      cwe: "",
      severity: "critical",
      category: undefined,
      limit: 0,
      offset: 0,
    });
    expect(mockedGet).toHaveBeenLastCalledWith("/vuln-db/patterns", {
      params: { q: "sqli", language: "python", severity: "critical", limit: 0, offset: 0 },
    });

    mockedGet.mockRejectedValueOnce(new Error("patterns failed"));
    await expect(getVulnDbPatterns({ q: "xss" })).rejects.toThrow("patterns failed");
  });

  it("getVulnDbCves compacts params cleanly and propagates errors", async () => {
    const list = { total: 1, items: [] };
    mockedGet.mockResolvedValueOnce({ data: list });
    await expect(getVulnDbCves()).resolves.toEqual(list);
    expect(mockedGet).toHaveBeenCalledWith("/vuln-db/cves", { params: undefined });

    mockedGet.mockResolvedValueOnce({ data: list });
    await getVulnDbCves({
      q: "CVE-2026-0001",
      ecosystem: "",
      package: "lodash",
      severity: undefined,
      offset: 0,
    });
    expect(mockedGet).toHaveBeenLastCalledWith("/vuln-db/cves", {
      params: { q: "CVE-2026-0001", package: "lodash", offset: 0 },
    });

    mockedGet.mockRejectedValueOnce(new Error("cves failed"));
    await expect(getVulnDbCves()).rejects.toThrow("cves failed");
  });

  it("importVulnDbBundle uploads FormData with multipart header and deleteVulnDbBundle encodes ID", async () => {
    const file = new File(['{"entries":[]}'], "bundle.json", { type: "application/json" });
    const importResp = {
      bundle: {
        id: "b-1",
        filename: "bundle.json",
        sha256: "deadbeef",
        entry_count: 1,
        imported_at: "2027-01-01T00:00:00Z",
      },
      imported_count: 1,
      skipped_count: 0,
    };
    mockedPost.mockResolvedValueOnce({ data: importResp });

    await expect(importVulnDbBundle(file)).resolves.toEqual(importResp);
    expect(mockedPost).toHaveBeenCalledTimes(1);
    const [url, body, config] = mockedPost.mock.calls[0];
    expect(url).toBe("/vuln-db/import");
    expect(body).toBeInstanceOf(FormData);
    expect((body as FormData).get("file")).toBe(file);
    expect(config).toEqual({ headers: { "Content-Type": "multipart/form-data" } });

    mockedPost.mockRejectedValueOnce(new Error("Bundle too large"));
    await expect(importVulnDbBundle(file)).rejects.toThrow("Bundle too large");

    mockedDelete.mockResolvedValueOnce({ data: { deleted: true, id: SPECIAL_SUB_ID } });
    await expect(deleteVulnDbBundle(SPECIAL_SUB_ID)).resolves.toEqual({
      deleted: true,
      id: SPECIAL_SUB_ID,
    });
    expect(mockedDelete).toHaveBeenCalledWith(
      `/vuln-db/bundles/${ENCODED_SPECIAL_SUB_ID}`,
    );

    mockedDelete.mockRejectedValueOnce(new Error("Not found"));
    await expect(deleteVulnDbBundle(SPECIAL_SUB_ID)).rejects.toThrow("Not found");
  });
});

describe("automation API", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("buildWebhookCallbackUrl normalizes leading slashes, existing /api/v1 prefix, and SSR window", () => {
    const origin = window.location.origin;
    expect(buildWebhookCallbackUrl("/webhooks/github/123")).toBe(
      `${origin}/api/v1/webhooks/github/123`,
    );
    expect(buildWebhookCallbackUrl("webhooks/gitlab/456")).toBe(
      `${origin}/api/v1/webhooks/gitlab/456`,
    );
    expect(buildWebhookCallbackUrl("/api/v1/webhooks/github/789")).toBe(
      `${origin}/api/v1/webhooks/github/789`,
    );
    expect(buildWebhookCallbackUrl("api/v1/webhooks/github/000")).toBe(
      `${origin}/api/v1/webhooks/github/000`,
    );

    vi.stubGlobal("window", undefined);
    expect(buildWebhookCallbackUrl("/webhooks/github/ssr")).toBe(
      "/api/v1/webhooks/github/ssr",
    );
    expect(buildWebhookCallbackUrl("/api/v1/webhooks/github/ssr")).toBe(
      "/api/v1/webhooks/github/ssr",
    );
  });

  it("webhook CRUD encodes IDs, normalizes non-array list responses, and propagates errors", async () => {
    const controller = new AbortController();
    const webhook = { id: "wh-1", project_id: SPECIAL_ID, provider: "github" as const };
    mockedGet.mockResolvedValueOnce({ data: [webhook] });
    await expect(getProjectWebhooks(SPECIAL_ID, controller.signal)).resolves.toEqual([webhook]);
    expect(mockedGet).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/webhooks`,
      { signal: controller.signal },
    );

    mockedGet.mockResolvedValueOnce({ data: { unexpected: true } });
    await expect(getProjectWebhooks(SPECIAL_ID)).resolves.toEqual([]);

    const createPayload = {
      provider: "github" as const,
      name: "CI Hook",
      secret: "s3cr3t",
      auto_comment_pr: true,
      audit_profile: "quick" as const,
    };
    mockedPost.mockResolvedValueOnce({ data: webhook });
    await expect(createProjectWebhook(SPECIAL_ID, createPayload)).resolves.toEqual(webhook);
    expect(mockedPost).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/webhooks`,
      createPayload,
    );

    const updatePayload = { enabled: false, clear_pr_token: true, target_branch: null };
    mockedPatch.mockResolvedValueOnce({ data: webhook });
    await expect(
      updateProjectWebhook(SPECIAL_ID, SPECIAL_SUB_ID, updatePayload),
    ).resolves.toEqual(webhook);
    expect(mockedPatch).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/webhooks/${ENCODED_SPECIAL_SUB_ID}`,
      updatePayload,
    );

    mockedDelete.mockResolvedValueOnce({ data: undefined });
    await expect(deleteProjectWebhook(SPECIAL_ID, SPECIAL_SUB_ID)).resolves.toBeUndefined();
    expect(mockedDelete).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/webhooks/${ENCODED_SPECIAL_SUB_ID}`,
    );

    mockedDelete.mockRejectedValueOnce(new Error("delete failed"));
    await expect(deleteProjectWebhook(SPECIAL_ID, SPECIAL_SUB_ID)).rejects.toThrow(
      "delete failed",
    );
  });

  it("schedule CRUD and run-now use exact HTTP methods, encoded IDs, and fallback arrays", async () => {
    const controller = new AbortController();
    const schedule = { id: "sch-1", project_id: SPECIAL_ID, cron_expr: "0 2 * * *" };
    mockedGet.mockResolvedValueOnce({ data: [schedule] });
    await expect(getProjectSchedules(SPECIAL_ID, controller.signal)).resolves.toEqual([schedule]);
    expect(mockedGet).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/schedules`,
      { signal: controller.signal },
    );

    mockedGet.mockResolvedValueOnce({ data: null });
    await expect(getProjectSchedules(SPECIAL_ID)).resolves.toEqual([]);

    const createPayload = {
      name: "Nightly",
      cron_expr: "0 2 * * *",
      branch: "main",
      audit_profile: "standard" as const,
      enabled: true,
    };
    mockedPost.mockResolvedValueOnce({ data: schedule });
    await expect(createProjectSchedule(SPECIAL_ID, createPayload)).resolves.toEqual(schedule);
    expect(mockedPost).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/schedules`,
      createPayload,
    );

    const updatePayload = { branch: null, enabled: false };
    mockedPatch.mockResolvedValueOnce({ data: schedule });
    await expect(
      updateProjectSchedule(SPECIAL_ID, SPECIAL_SUB_ID, updatePayload),
    ).resolves.toEqual(schedule);
    expect(mockedPatch).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/schedules/${ENCODED_SPECIAL_SUB_ID}`,
      updatePayload,
    );

    mockedDelete.mockResolvedValueOnce({ data: undefined });
    await expect(deleteProjectSchedule(SPECIAL_ID, SPECIAL_SUB_ID)).resolves.toBeUndefined();
    expect(mockedDelete).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/schedules/${ENCODED_SPECIAL_SUB_ID}`,
    );

    const runResp = { task_id: "t-9", status: "queued" };
    mockedPost.mockResolvedValueOnce({ data: runResp });
    await expect(runProjectScheduleNow(SPECIAL_ID, SPECIAL_SUB_ID)).resolves.toEqual(runResp);
    expect(mockedPost).toHaveBeenLastCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/schedules/${ENCODED_SPECIAL_SUB_ID}/run-now`,
    );

    mockedPost.mockRejectedValueOnce(new Error("schedule disabled"));
    await expect(runProjectScheduleNow(SPECIAL_ID, SPECIAL_SUB_ID)).rejects.toThrow(
      "schedule disabled",
    );
  });

  it("exportProjectSbom parses header counts across Headers.get and plain objects, wraps untyped blobs, and skips download on error", async () => {
    const typedBlob = new Blob(['{"bomFormat":"CycloneDX"}'], {
      type: "application/vnd.cyclonedx+json",
    });
    const getterHeaders = {
      get: (name: string) =>
        name === "X-SBOM-Components" ? " 14 " : name === "X-SBOM-Vulnerabilities" ? "0" : null,
    };
    mockedGet.mockResolvedValueOnce({ data: typedBlob, headers: getterHeaders });

    const res1 = await exportProjectSbom(SPECIAL_ID);
    expect(mockedGet).toHaveBeenCalledWith(`/projects/${ENCODED_SPECIAL_ID}/sbom`, {
      responseType: "blob",
    });
    expect(mockedDownloadBlob).toHaveBeenCalledWith(typedBlob, "sbom.cdx.json");
    expect(res1).toEqual({
      filename: "sbom.cdx.json",
      componentsCount: 14,
      vulnerabilitiesCount: 0,
    });

    // Plain headers fallback when get() returns empty; also verifies floor & invalid value rejection
    mockedDownloadBlob.mockClear();
    const rawPayload = '{"bomFormat":"CycloneDX"}';
    mockedGet.mockResolvedValueOnce({
      data: rawPayload,
      headers: {
        get: () => "   ",
        "x-sbom-components": "7.9",
        "X-SBOM-Vulnerabilities": "-3",
      },
    });
    const res2 = await exportProjectSbom(SPECIAL_ID);
    const [wrappedBlob, filename] = mockedDownloadBlob.mock.calls[0];
    expect(filename).toBe("sbom.cdx.json");
    expect(wrappedBlob).toBeInstanceOf(Blob);
    expect((wrappedBlob as Blob).type).toBe("application/vnd.cyclonedx+json");
    expect(await readBlobText(wrappedBlob as Blob)).toBe(rawPayload);
    expect(res2).toEqual({
      filename: "sbom.cdx.json",
      componentsCount: 7,
      vulnerabilitiesCount: null,
    });

    // Non-object headers and invalid strings return null counts
    mockedDownloadBlob.mockClear();
    mockedGet.mockResolvedValueOnce({
      data: new Blob(["{}"], { type: "" }),
      headers: null,
    });
    const res3 = await exportProjectSbom(SPECIAL_ID);
    expect(res3).toEqual({
      filename: "sbom.cdx.json",
      componentsCount: null,
      vulnerabilitiesCount: null,
    });
    expect((mockedDownloadBlob.mock.calls[0][0] as Blob).type).toBe(
      "application/vnd.cyclonedx+json",
    );

    mockedGet.mockResolvedValueOnce({
      data: typedBlob,
      headers: { "x-sbom-components": "not-a-number", "x-sbom-vulnerabilities": "Infinity" },
    });
    await expect(exportProjectSbom(SPECIAL_ID)).resolves.toEqual({
      filename: "sbom.cdx.json",
      componentsCount: null,
      vulnerabilitiesCount: null,
    });

    mockedGet.mockResolvedValueOnce({
      data: typedBlob,
      headers: { "content-type": "application/json", "x-sbom-components": "   " },
    });
    await expect(exportProjectSbom(SPECIAL_ID)).resolves.toEqual({
      filename: "sbom.cdx.json",
      componentsCount: null,
      vulnerabilitiesCount: null,
    });

    // Error propagation skips downloadBlob
    mockedDownloadBlob.mockClear();
    mockedGet.mockRejectedValueOnce(new Error("SBOM unavailable"));
    await expect(exportProjectSbom(SPECIAL_ID)).rejects.toThrow("SBOM unavailable");
    expect(mockedDownloadBlob).not.toHaveBeenCalled();
  });

  it("alert channel CRUD, test, and runTaskPrReview use exact URLs/methods and handle errors", async () => {
    const controller = new AbortController();
    const channel = { id: "ch-1", name: "Slack SecOps", provider: "slack" as const };
    mockedGet.mockResolvedValueOnce({ data: [channel] });
    await expect(getProjectAlertChannels(SPECIAL_ID, controller.signal)).resolves.toEqual([
      channel,
    ]);
    expect(mockedGet).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/alert-channels`,
      { signal: controller.signal },
    );

    mockedGet.mockResolvedValueOnce({ data: "invalid" });
    await expect(getProjectAlertChannels(SPECIAL_ID)).resolves.toEqual([]);

    const createPayload = {
      name: "Slack SecOps",
      provider: "slack" as const,
      url: "https://hooks.slack.example/abc",
      events: ["new_critical_high" as const],
      min_severity: "high" as const,
      only_if_new_findings: true,
    };
    mockedPost.mockResolvedValueOnce({ data: channel });
    await expect(createProjectAlertChannel(SPECIAL_ID, createPayload)).resolves.toEqual(channel);
    expect(mockedPost).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/alert-channels`,
      createPayload,
    );

    const updatePayload = { clear_secret: true, enabled: false };
    mockedPatch.mockResolvedValueOnce({ data: channel });
    await expect(
      updateProjectAlertChannel(SPECIAL_ID, SPECIAL_SUB_ID, updatePayload),
    ).resolves.toEqual(channel);
    expect(mockedPatch).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/alert-channels/${ENCODED_SPECIAL_SUB_ID}`,
      updatePayload,
    );

    mockedDelete.mockResolvedValueOnce({ data: undefined });
    await expect(
      deleteProjectAlertChannel(SPECIAL_ID, SPECIAL_SUB_ID),
    ).resolves.toBeUndefined();
    expect(mockedDelete).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/alert-channels/${ENCODED_SPECIAL_SUB_ID}`,
    );

    const testResp = {
      channel_id: SPECIAL_SUB_ID,
      provider: "slack",
      sent: true,
      status_code: 200,
      url_masked: "https://hooks.slack.example/***",
      error: null,
    };
    mockedPost.mockResolvedValueOnce({ data: testResp });
    await expect(testProjectAlertChannel(SPECIAL_ID, SPECIAL_SUB_ID)).resolves.toEqual(testResp);
    expect(mockedPost).toHaveBeenLastCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/alert-channels/${ENCODED_SPECIAL_SUB_ID}/test`,
    );

    const prPayload = {
      provider: "github" as const,
      repo: "org/repo",
      pr_number: 42,
      dry_run: true,
      only_new: true,
    };
    const prResp = {
      dry_run: true,
      posted: false,
      provider: "github" as const,
      repo: "org/repo",
      pr_number: 42,
      api_base: "https://api.github.com",
      commit_status: "success",
      inline_comments_count: 2,
      summary_markdown: "## Summary",
    };
    mockedPost.mockResolvedValueOnce({ data: prResp });
    await expect(runTaskPrReview(SPECIAL_ID, prPayload)).resolves.toEqual(prResp);
    expect(mockedPost).toHaveBeenLastCalledWith(
      `/agent-tasks/${ENCODED_SPECIAL_ID}/pr-review`,
      prPayload,
    );

    mockedPost.mockRejectedValueOnce(new Error("PR review failed"));
    await expect(runTaskPrReview(SPECIAL_ID, prPayload)).rejects.toThrow("PR review failed");
  });
});

describe("researchWorkbench API", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("exports expected FP memory constants", () => {
    expect(MEMORY_DAYS_OPTIONS).toEqual([30, 90, 180]);
    expect(REMEMBER_FP_STATUSES.has("false_positive")).toBe(true);
    expect(REMEMBER_FP_STATUSES.has("rejected_fp")).toBe(true);
    expect(REMEMBER_FP_STATUSES.has("accepted_risk")).toBe(true);
    expect(REMEMBER_FP_STATUSES.has("wont_fix")).toBe(true);
    expect(REMEMBER_FP_STATUSES.has("confirmed")).toBe(false);
    expect(REMEMBER_FP_STATUSES.has("open")).toBe(false);
  });

  it("sendTaskControl and getTaskControlEvents encode taskId and forward signal", async () => {
    const controller = new AbortController();
    const event = {
      id: "evt-1",
      task_id: SPECIAL_ID,
      project_id: "p-1",
      actor_id: "u-1",
      action: "STEER" as const,
      payload: { directive: "Focus on auth" },
      status: "pending",
      applied_at: null,
      created_at: "2027-01-01T00:00:00Z",
    };
    mockedPost.mockResolvedValueOnce({ data: event });
    await expect(
      sendTaskControl(SPECIAL_ID, { action: "STEER", directive: "Focus on auth" }),
    ).resolves.toEqual(event);
    expect(mockedPost).toHaveBeenCalledWith(`/agent-tasks/${ENCODED_SPECIAL_ID}/control`, {
      action: "STEER",
      directive: "Focus on auth",
    });

    mockedGet.mockResolvedValueOnce({ data: [event] });
    await expect(getTaskControlEvents(SPECIAL_ID, controller.signal)).resolves.toEqual([event]);
    expect(mockedGet).toHaveBeenCalledWith(`/agent-tasks/${ENCODED_SPECIAL_ID}/control`, {
      signal: controller.signal,
    });

    mockedPost.mockRejectedValueOnce(new Error("Task already finished"));
    await expect(sendTaskControl(SPECIAL_ID, { action: "PAUSE" })).rejects.toThrow(
      "Task already finished",
    );
  });

  it("test profile CRUD and patch/dual-proof verification encode IDs and preserve payload shapes", async () => {
    const controller = new AbortController();
    const profilesResp = { presets: [], profiles: [] };
    mockedGet.mockResolvedValueOnce({ data: profilesResp });
    await expect(getProjectTestProfiles(SPECIAL_ID, controller.signal)).resolves.toEqual(
      profilesResp,
    );
    expect(mockedGet).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/test-profiles`,
      { signal: controller.signal },
    );

    const createBody = {
      name: "Pytest",
      docker_image: "python:3.12-slim",
      command_argv: ["pytest", "-q"],
      timeout_seconds: 120,
      network_disabled: true,
    };
    mockedPost.mockResolvedValueOnce({ data: { id: "prof-1", ...createBody, enabled: true } });
    await createProjectTestProfile(SPECIAL_ID, createBody);
    expect(mockedPost).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/test-profiles`,
      createBody,
    );

    mockedDelete.mockResolvedValueOnce({ data: { deleted: true, id: SPECIAL_SUB_ID } });
    await expect(deleteProjectTestProfile(SPECIAL_ID, SPECIAL_SUB_ID)).resolves.toEqual({
      deleted: true,
      id: SPECIAL_SUB_ID,
    });
    expect(mockedDelete).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/test-profiles/${ENCODED_SPECIAL_SUB_ID}`,
    );

    const patchBody = { patch: "--- a/x.py\n+++ b/x.py\n", profile_id: "prof-1" };
    const runResult = { id: "run-1", outcome: "TESTS_PASSED" as const };
    mockedPost.mockResolvedValueOnce({ data: runResult });
    await expect(verifyProjectPatch(SPECIAL_ID, patchBody)).resolves.toEqual(runResult);
    expect(mockedPost).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/verify-patch`,
      patchBody,
    );

    const dualBody = {
      patch: patchBody.patch,
      poc_script: "assert True",
      poc_language: "python",
      finding_id: "f-1",
    };
    mockedPost.mockResolvedValueOnce({ data: { id: "run-2", outcome: "VERIFIED_FIX" } });
    await verifyDualProof(SPECIAL_ID, dualBody);
    expect(mockedPost).toHaveBeenLastCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/verify-dual-proof`,
      dualBody,
    );

    mockedGet.mockResolvedValueOnce({ data: [runResult] });
    await expect(
      getProjectVerificationRuns(SPECIAL_ID, { finding_id: "f-1", limit: 5 }, controller.signal),
    ).resolves.toEqual([runResult]);
    expect(mockedGet).toHaveBeenLastCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/verification-runs`,
      { params: { finding_id: "f-1", limit: 5 }, signal: controller.signal },
    );

    mockedPost.mockRejectedValueOnce(new Error("Sandbox unavailable"));
    await expect(verifyDualProof(SPECIAL_ID, dualBody)).rejects.toThrow("Sandbox unavailable");
  });

  it("exportTaskPatch builds params, sanitizes Content-Disposition filenames, wraps untyped blobs, and falls back safely", async () => {
    const patchBlob = new Blob(["diff --git a/a b/a"], { type: "text/x-patch" });
    mockedGet.mockResolvedValueOnce({
      data: patchBlob,
      headers: { "content-disposition": 'attachment; filename="fix-001.patch"' },
    });

    const r1 = await exportTaskPatch(SPECIAL_ID, SPECIAL_SUB_ID, {
      finding_id: "finding-9",
      verified_only: true,
    });
    expect(mockedGet).toHaveBeenCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/tasks/${ENCODED_SPECIAL_SUB_ID}/export-patch`,
      {
        params: { finding_id: "finding-9", verified_only: true },
        responseType: "blob",
      },
    );
    expect(r1).toEqual({ blob: patchBlob, filename: "fix-001.patch" });

    // RFC 5987 filename*
    mockedGet.mockResolvedValueOnce({
      data: patchBlob,
      headers: { "content-disposition": "attachment; filename*=UTF-8''verified-fix.patch" },
    });
    const r2 = await exportTaskPatch(SPECIAL_ID, "task-abc123456");
    expect(mockedGet).toHaveBeenLastCalledWith(
      `/projects/${ENCODED_SPECIAL_ID}/tasks/task-abc123456/export-patch`,
      {
        params: { verified_only: false },
        responseType: "blob",
      },
    );
    expect(r2.filename).toBe("verified-fix.patch");

    // Path traversal slashes sanitized
    mockedGet.mockResolvedValueOnce({
      data: "--- a/x\n+++ b/x",
      headers: { "content-disposition": 'attachment; filename="../../evil\\fix.patch"' },
    });
    const r3 = await exportTaskPatch(SPECIAL_ID, "task-123");
    expect(r3.filename).toBe(".._.._evil_fix.patch");
    expect(r3.blob.type).toBe("text/x-patch");
    expect(await readBlobText(r3.blob)).toBe("--- a/x\n+++ b/x");

    // Empty / missing / non-string header falls back to sanitized 8-char task ID prefix
    mockedGet.mockResolvedValueOnce({
      data: new Blob(["patch"], { type: "" }),
      headers: { "content-disposition": 'attachment; filename="   "' },
    });
    const r4 = await exportTaskPatch(SPECIAL_ID, "task/99?abcdef");
    expect(r4.filename).toBe("shadowlens-task_99_.patch");
    expect(r4.blob.type).toBe("text/x-patch");

    mockedGet.mockResolvedValueOnce({
      data: patchBlob,
      headers: { "content-disposition": "attachment" },
    });
    const r5 = await exportTaskPatch(SPECIAL_ID, "task/99?abcdef");
    expect(r5.filename).toBe("shadowlens-task_99_.patch");

    mockedGet.mockResolvedValueOnce({
      data: patchBlob,
      headers: {},
    });
    const r6 = await exportTaskPatch(SPECIAL_ID, "");
    expect(r6.filename).toBe("shadowlens-task.patch");

    mockedGet.mockRejectedValueOnce(new Error("export patch failed"));
    await expect(exportTaskPatch(SPECIAL_ID, "t-1")).rejects.toThrow("export patch failed");
  });
});

describe("observabilityLab API", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("getTaskTelemetryHeatmap encodes taskId, forwards signal, and propagates errors", async () => {
    const controller = new AbortController();
    const heatmap = { task_id: SPECIAL_ID, status: "completed", duration_ms: 1200 };
    mockedGet.mockResolvedValueOnce({ data: heatmap });
    await expect(getTaskTelemetryHeatmap(SPECIAL_ID, controller.signal)).resolves.toEqual(
      heatmap,
    );
    expect(mockedGet).toHaveBeenCalledWith(
      `/agent-tasks/${ENCODED_SPECIAL_ID}/telemetry-heatmap`,
      { signal: controller.signal },
    );

    mockedGet.mockRejectedValueOnce(new Error("telemetry failed"));
    await expect(getTaskTelemetryHeatmap(SPECIAL_ID)).rejects.toThrow("telemetry failed");
  });

  it("getBenchmarkLabRuns and runOfflineBenchmark pass suite only when provided", async () => {
    const controller = new AbortController();
    const runsResp = { runs: [], running: false };
    mockedGet.mockResolvedValueOnce({ data: runsResp });
    await expect(getBenchmarkLabRuns()).resolves.toEqual(runsResp);
    expect(mockedGet).toHaveBeenCalledWith("/benchmark-lab/runs", {
      params: undefined,
      signal: undefined,
    });

    mockedGet.mockResolvedValueOnce({ data: runsResp });
    await getBenchmarkLabRuns(controller.signal, "v14_cve_corpus");
    expect(mockedGet).toHaveBeenLastCalledWith("/benchmark-lab/runs", {
      params: { suite: "v14_cve_corpus" },
      signal: controller.signal,
    });

    const singleRun = { run_id: "r-1", status: "passed" };
    mockedPost.mockResolvedValueOnce({ data: singleRun });
    await expect(runOfflineBenchmark()).resolves.toEqual(singleRun);
    expect(mockedPost).toHaveBeenCalledWith("/benchmark-lab/run-offline", undefined, undefined);

    mockedPost.mockResolvedValueOnce({ data: singleRun });
    await runOfflineBenchmark("all");
    expect(mockedPost).toHaveBeenLastCalledWith("/benchmark-lab/run-offline", undefined, {
      params: { suite: "all" },
    });

    mockedPost.mockRejectedValueOnce(new Error("benchmark busy"));
    await expect(runOfflineBenchmark("offline")).rejects.toThrow("benchmark busy");
  });

  it("getBenchmarkComparison trims project_id, floors positive finite limits, and drops invalid params", async () => {
    const controller = new AbortController();
    const comp = { groups: [], total_tasks_analyzed: 0 };
    mockedGet.mockResolvedValueOnce({ data: comp });
    await expect(getBenchmarkComparison()).resolves.toEqual(comp);
    expect(mockedGet).toHaveBeenCalledWith("/benchmark-lab/compare", {
      params: undefined,
      signal: undefined,
    });

    mockedGet.mockResolvedValueOnce({ data: comp });
    await getBenchmarkComparison({ project_id: "   ", limit: 0 }, controller.signal);
    expect(mockedGet).toHaveBeenLastCalledWith("/benchmark-lab/compare", {
      params: undefined,
      signal: controller.signal,
    });

    mockedGet.mockResolvedValueOnce({ data: comp });
    await getBenchmarkComparison({ project_id: "  proj-1  ", limit: 12.9 });
    expect(mockedGet).toHaveBeenLastCalledWith("/benchmark-lab/compare", {
      params: { project_id: "proj-1", limit: 12 },
      signal: undefined,
    });

    mockedGet.mockResolvedValueOnce({ data: comp });
    await getBenchmarkComparison({ limit: Number.POSITIVE_INFINITY });
    expect(mockedGet).toHaveBeenLastCalledWith("/benchmark-lab/compare", {
      params: undefined,
      signal: undefined,
    });
  });

  it("cleanupManagedSandboxes includes max_age_seconds >= 0 and omits invalid/negative values", async () => {
    const result = {
      containers_removed: 2,
      volumes_removed: 1,
      temp_dirs_removed: 3,
      errors: [],
    };
    mockedPost.mockResolvedValueOnce({ data: result });
    await expect(cleanupManagedSandboxes()).resolves.toEqual(result);
    expect(mockedPost).toHaveBeenCalledWith("/system/sandboxes/cleanup", undefined, {
      params: undefined,
    });

    mockedPost.mockResolvedValueOnce({ data: result });
    await cleanupManagedSandboxes(0);
    expect(mockedPost).toHaveBeenLastCalledWith("/system/sandboxes/cleanup", undefined, {
      params: { max_age_seconds: 0 },
    });

    mockedPost.mockResolvedValueOnce({ data: result });
    await cleanupManagedSandboxes(3600);
    expect(mockedPost).toHaveBeenLastCalledWith("/system/sandboxes/cleanup", undefined, {
      params: { max_age_seconds: 3600 },
    });

    mockedPost.mockResolvedValueOnce({ data: result });
    await cleanupManagedSandboxes(-10);
    expect(mockedPost).toHaveBeenLastCalledWith("/system/sandboxes/cleanup", undefined, {
      params: undefined,
    });

    mockedPost.mockResolvedValueOnce({ data: result });
    await cleanupManagedSandboxes(Number.NaN);
    expect(mockedPost).toHaveBeenLastCalledWith("/system/sandboxes/cleanup", undefined, {
      params: undefined,
    });

    mockedPost.mockRejectedValueOnce(new Error("docker down"));
    await expect(cleanupManagedSandboxes(60)).rejects.toThrow("docker down");
  });
});

describe("reportExport service", () => {
  const fixedNow = new Date("2027-01-02T03:04:05.678Z").getTime();
  let capturedBlobs: Blob[] = [];
  let createdUrls: string[] = [];
  let revokedUrls: string[] = [];
  let clickedLinks: Array<{ download: string; href: string }> = [];
  let origCreateObjectURL: typeof URL.createObjectURL;
  let origRevokeObjectURL: typeof URL.revokeObjectURL;

  const baseTask: AuditTask = {
    id: "12345678-90ab-cdef-1234-567890abcdef",
    project_id: "proj-1",
    task_type: "repository",
    status: "completed",
    branch_name: "main",
    exclude_patterns: "[]",
    scan_config: "{}",
    total_files: 10,
    scanned_files: 10,
    total_lines: 500,
    issues_count: 5,
    quality_score: 82,
    created_by: "user-1",
    created_at: "2027-01-01T00:00:00Z",
    completed_at: "2027-01-01T00:10:00Z",
    project: {
      id: "proj-1",
      name: "ShadowLens Demo",
      source_type: "repository",
      repository_url: "https://user:super-secret-token@example.com/repo.git",
      default_branch: "main",
      programming_languages: '["typescript"]',
      owner_id: "user-1",
      is_active: true,
      created_at: "2027-01-01T00:00:00Z",
      updated_at: "2027-01-01T00:00:00Z",
    },
  };

  function makeIssue(overrides: Partial<AuditIssue>): AuditIssue {
    return {
      id: "issue-1",
      task_id: baseTask.id,
      file_path: "src/app.ts",
      line_number: 10,
      column_number: 4,
      issue_type: "security",
      severity: "high",
      title: "Issue Title",
      description: "Desc",
      code_snippet: "const x = 1;",
      suggestion: "Fix it",
      ai_explanation: "Because...",
      status: "open",
      created_at: "2027-01-01T00:05:00Z",
      ...overrides,
    };
  }

  beforeEach(() => {
    vi.clearAllMocks();
    vi.useFakeTimers();
    vi.setSystemTime(fixedNow);
    capturedBlobs = [];
    createdUrls = [];
    revokedUrls = [];
    clickedLinks = [];
    origCreateObjectURL = URL.createObjectURL;
    origRevokeObjectURL = URL.revokeObjectURL;

    URL.createObjectURL = vi.fn((blob: Blob) => {
      capturedBlobs.push(blob);
      const url = `blob:test/${capturedBlobs.length}`;
      createdUrls.push(url);
      return url;
    }) as typeof URL.createObjectURL;
    URL.revokeObjectURL = vi.fn((url: string) => {
      revokedUrls.push(url);
    });
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      clickedLinks.push({ download: this.download, href: this.href });
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    URL.createObjectURL = origCreateObjectURL;
    URL.revokeObjectURL = origRevokeObjectURL;
  });

  it("exportToJSON formats metadata, counts, JSON escaping, and omits unmapped sensitive fields", async () => {
    const trickySnippet = 'const s = "a\\b\\n\\t";\n</script><img src=x onerror=alert(1)>\u0000';
    const taskWithExtra = {
      ...baseTask,
      provenance: { internal_token: "SECRET_PROVENANCE_TOKEN" },
    } as AuditTask;
    const issueWithExtra = {
      ...makeIssue({
        id: "i-1",
        severity: "critical",
        issue_type: "security",
        title: 'SQLi "quoted" \\ path',
        description: "Line1\nLine2\r\nLine3",
        code_snippet: trickySnippet,
      }),
      resolved_by: "internal-reviewer-secret",
    } as AuditIssue;
    const issues: AuditIssue[] = [
      issueWithExtra,
      makeIssue({ id: "i-2", severity: "high", issue_type: "bug" }),
      makeIssue({ id: "i-3", severity: "medium", issue_type: "performance" }),
      makeIssue({ id: "i-4", severity: "low", issue_type: "style" }),
      makeIssue({ id: "i-5", severity: "low", issue_type: "maintainability" }),
    ];

    await exportToJSON(taskWithExtra, issues);

    expect(clickedLinks).toEqual([
      {
        download: `audit-report-12345678-${fixedNow}.json`,
        href: "blob:test/1",
      },
    ]);
    expect(revokedUrls).toEqual(createdUrls);
    expect(capturedBlobs[0].type).toBe("application/json");

    const rawText = await readBlobText(capturedBlobs[0]);
    expect(rawText).not.toContain("super-secret-token");
    expect(rawText).not.toContain("SECRET_PROVENANCE_TOKEN");
    expect(rawText).not.toContain("internal-reviewer-secret");

    const parsed = JSON.parse(rawText);
    expect(parsed.metadata).toEqual({
      exportDate: "2027-01-02T03:04:05.678Z",
      version: "1.0.0",
      format: "JSON",
    });
    expect(parsed.task.projectName).toBe("ShadowLens Demo");
    expect(parsed.task.qualityScore).toBe(82);
    expect(parsed.issues[0].title).toBe('SQLi "quoted" \\ path');
    expect(parsed.issues[0].description).toBe("Line1\nLine2\r\nLine3");
    expect(parsed.issues[0].codeSnippet).toBe(trickySnippet);
    expect(parsed.summary).toEqual({
      totalIssues: 5,
      critical: 1,
      high: 1,
      medium: 1,
      low: 2,
      byType: {
        security: 1,
        bug: 1,
        performance: 1,
        style: 1,
        maintainability: 1,
      },
    });
  });

  it("exportToJSON falls back to localized unknownProject when project name is missing and handles empty issues", async () => {
    const taskWithoutProject: AuditTask = { ...baseTask, project: undefined };
    await exportToJSON(taskWithoutProject, []);

    const parsed = JSON.parse(await readBlobText(capturedBlobs[0]));
    expect(parsed.task.projectName).toBe(i18n.t("common:unknownProject"));
    expect(parsed.issues).toEqual([]);
    expect(parsed.summary).toEqual({
      totalIssues: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      byType: {
        security: 0,
        bug: 0,
        performance: 0,
        style: 0,
        maintainability: 0,
      },
    });
  });

  it("exportToMarkdown downloads backend blob and propagates errors directly", async () => {
    const mdBlob = new Blob(["# Audit Report"], { type: "text/markdown" });
    mockedExportMarkdown.mockResolvedValueOnce(mdBlob);

    await exportToMarkdown(baseTask, []);
    expect(mockedExportMarkdown).toHaveBeenCalledWith(baseTask.id);
    expect(capturedBlobs[0]).toBe(mdBlob);
    expect(clickedLinks).toEqual([
      {
        download: `audit-report-12345678-${fixedNow}.md`,
        href: "blob:test/1",
      },
    ]);
    expect(revokedUrls).toEqual(["blob:test/1"]);

    mockedExportMarkdown.mockRejectedValueOnce(new Error("raw markdown failure"));
    await expect(exportToMarkdown(baseTask, [])).rejects.toThrow("raw markdown failure");
  });

  it("exportToPDF and exportInstantToPDF download PDF blobs and scrub raw backend error messages on failure", async () => {
    const consoleSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const pdfBlob = new Blob(["%PDF-1.7"], { type: "application/pdf" });
    mockedExportTaskPdf.mockResolvedValueOnce(pdfBlob);

    await exportToPDF(baseTask, []);
    expect(mockedExportTaskPdf).toHaveBeenCalledWith(baseTask.id);
    expect(capturedBlobs[0]).toBe(pdfBlob);
    expect(clickedLinks[0].download).toBe(`audit-report-12345678-${fixedNow}.pdf`);

    mockedExportInstantPdf.mockResolvedValueOnce(pdfBlob);
    await exportInstantToPDF("analysis-42", "python");
    expect(mockedExportInstantPdf).toHaveBeenCalledWith("analysis-42");
    expect(clickedLinks[1].download).toBe(`instant-analysis-python-${fixedNow}.pdf`);

    const localizedMsg = i18n.t("audit:couldNotExportPdfTryAgainLater");
    mockedExportTaskPdf.mockRejectedValueOnce(new Error("psycopg2 password=topsecret"));
    await expect(exportToPDF(baseTask, [])).rejects.toThrow(localizedMsg);
    expect(consoleSpy).toHaveBeenCalledWith("Failed to export PDF:", expect.any(Error));

    mockedExportInstantPdf.mockRejectedValueOnce(new Error("internal stack trace secret"));
    await expect(exportInstantToPDF("analysis-42", "python")).rejects.toThrow(localizedMsg);
    expect(consoleSpy).toHaveBeenCalledWith(
      "Failed to export instant PDF:",
      expect.any(Error),
    );
  });

  it("exportInstantToJSON combines LLM and deterministic counts, preserves xai/escaping, and defaults missing deterministic findings", async () => {
    const analysisResult: CodeAnalysisResult & {
      audit_domain?: string;
      deterministic_findings?: Array<Record<string, unknown>>;
    } = {
      audit_domain: "security",
      quality_score: 70,
      issues: [
        {
          type: "security",
          severity: "high",
          title: 'Command "Injection"',
          description: "Unsanitized input\npassed to shell",
          suggestion: "Use argv array",
          line: 12,
          column: 8,
          code_snippet: 'subprocess.run(f"ls {user_input}", shell=True)',
          ai_explanation: "Allows arbitrary command execution",
          xai: {
            what: "OS command injection",
            why: "Shell metacharacters interpreted",
            how: "Pass list args with shell=False",
            learn_more: "https://cwe.mitre.org/data/definitions/78.html",
          },
        },
      ],
      deterministic_findings: [{ rule_id: "DET-001", severity: "critical" }],
      summary: {
        total_issues: 1,
        critical_issues: 0,
        high_issues: 1,
        medium_issues: 0,
        low_issues: 0,
      },
      metrics: {
        complexity: 5,
        maintainability: 80,
        security: 40,
        performance: 90,
      },
    };

    exportInstantToJSON(analysisResult, "python", 345);
    expect(clickedLinks[0].download).toBe(`instant-analysis-python-${fixedNow}.json`);
    expect(revokedUrls).toEqual(["blob:test/1"]);
    const parsed = JSON.parse(await readBlobText(capturedBlobs[0]));
    expect(parsed.metadata).toEqual({
      exportDate: "2027-01-02T03:04:05.678Z",
      version: "1.0.0",
      format: "JSON",
      type: "instant-analysis",
    });
    expect(parsed.analysis).toEqual({
      language: "python",
      auditDomain: "security",
      analysisTime: 345,
      qualityScore: 70,
      issuesCount: 2,
      llmIssuesCount: 1,
      deterministicFindingsCount: 1,
    });
    expect(parsed.issues[0].title).toBe('Command "Injection"');
    expect(parsed.issues[0].xai.what).toBe("OS command injection");
    expect(parsed.deterministicFindings).toEqual([{ rule_id: "DET-001", severity: "critical" }]);

    // Missing deterministic_findings defaults to []
    const minimalResult: CodeAnalysisResult = {
      issues: [],
      quality_score: 100,
      summary: {
        total_issues: 0,
        critical_issues: 0,
        high_issues: 0,
        medium_issues: 0,
        low_issues: 0,
      },
      metrics: {
        complexity: 1,
        maintainability: 100,
        security: 100,
        performance: 100,
      },
    };
    exportInstantToJSON(minimalResult, "typescript", 120);
    const parsedMinimal = JSON.parse(await readBlobText(capturedBlobs[1]));
    expect(parsedMinimal.deterministicFindings).toEqual([]);
    expect(parsedMinimal.analysis.issuesCount).toBe(0);
    expect(parsedMinimal.analysis.deterministicFindingsCount).toBe(0);
    expect(parsedMinimal.analysis.llmIssuesCount).toBe(0);
  });
});
