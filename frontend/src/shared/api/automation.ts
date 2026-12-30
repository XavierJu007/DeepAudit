import { apiClient } from "./serverClient";
import { downloadBlob } from "@/shared/utils/utils";

export type WebhookProvider = "github" | "gitlab";
export type AutomationAuditProfile = "quick" | "standard" | "deep" | "ensemble";

export interface ProjectWebhook {
  id: string;
  project_id: string;
  provider: WebhookProvider;
  name: string;
  has_secret: boolean;
  has_pr_token: boolean;
  auto_comment_pr: boolean;
  enabled: boolean;
  audit_profile: AutomationAuditProfile | string;
  target_branch: string | null;
  callback_path: string;
  last_triggered_at: string | null;
  last_status: string | null;
  last_task_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface CreateWebhookPayload {
  provider: WebhookProvider;
  name: string;
  secret: string;
  pr_token?: string;
  auto_comment_pr?: boolean;
  enabled?: boolean;
  audit_profile?: AutomationAuditProfile;
  target_branch?: string;
}

export interface UpdateWebhookPayload {
  provider?: WebhookProvider;
  name?: string;
  secret?: string;
  pr_token?: string;
  auto_comment_pr?: boolean;
  enabled?: boolean;
  audit_profile?: AutomationAuditProfile;
  target_branch?: string | null;
}

export interface ProjectSchedule {
  id: string;
  project_id: string;
  name: string;
  cron_expr: string;
  branch: string | null;
  audit_profile: AutomationAuditProfile | string;
  enabled: boolean;
  last_run_at: string | null;
  next_run_at: string | null;
  last_status: string | null;
  last_task_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface CreateSchedulePayload {
  name: string;
  cron_expr: string;
  branch?: string;
  audit_profile?: AutomationAuditProfile;
  enabled?: boolean;
}

export interface UpdateSchedulePayload {
  name?: string;
  cron_expr?: string;
  branch?: string | null;
  audit_profile?: AutomationAuditProfile;
  enabled?: boolean;
}

export interface RunScheduleResponse {
  task_id?: string;
  status?: string;
  schedule?: ProjectSchedule;
  [key: string]: unknown;
}

export interface SbomExportResult {
  filename: string;
  componentsCount: number | null;
  vulnerabilitiesCount: number | null;
}

function readHeaderValue(headers: unknown, headerName: string): string | null {
  if (!headers || typeof headers !== "object") return null;
  const record = headers as { get?: (name: string) => unknown } & Record<string, unknown>;
  if (typeof record.get === "function") {
    const value = record.get(headerName);
    if (value != null && String(value).trim() !== "") return String(value).trim();
  }
  const lowerTarget = headerName.toLowerCase();
  for (const key of Object.keys(record)) {
    if (key.toLowerCase() === lowerTarget) {
      const value = record[key];
      if (value != null && String(value).trim() !== "") return String(value).trim();
    }
  }
  return null;
}

function parseHeaderCount(headers: unknown, headerName: string): number | null {
  const raw = readHeaderValue(headers, headerName);
  if (raw === null) return null;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed < 0) return null;
  return Math.floor(parsed);
}

export function buildWebhookCallbackUrl(callbackPath: string): string {
  const origin = typeof window !== "undefined" ? window.location.origin : "";
  const normalizedPath = callbackPath.startsWith("/") ? callbackPath : `/${callbackPath}`;
  if (normalizedPath.startsWith("/api/v1/")) {
    return `${origin}${normalizedPath}`;
  }
  return `${origin}/api/v1${normalizedPath}`;
}

export async function getProjectWebhooks(
  projectId: string,
  signal?: AbortSignal,
): Promise<ProjectWebhook[]> {
  const res = await apiClient.get<ProjectWebhook[]>(
    `/projects/${encodeURIComponent(projectId)}/webhooks`,
    { signal },
  );
  return Array.isArray(res.data) ? res.data : [];
}

export async function createProjectWebhook(
  projectId: string,
  payload: CreateWebhookPayload,
): Promise<ProjectWebhook> {
  const res = await apiClient.post<ProjectWebhook>(
    `/projects/${encodeURIComponent(projectId)}/webhooks`,
    payload,
  );
  return res.data;
}

export async function updateProjectWebhook(
  projectId: string,
  webhookId: string,
  payload: UpdateWebhookPayload,
): Promise<ProjectWebhook> {
  const res = await apiClient.patch<ProjectWebhook>(
    `/projects/${encodeURIComponent(projectId)}/webhooks/${encodeURIComponent(webhookId)}`,
    payload,
  );
  return res.data;
}

export async function deleteProjectWebhook(
  projectId: string,
  webhookId: string,
): Promise<void> {
  await apiClient.delete(
    `/projects/${encodeURIComponent(projectId)}/webhooks/${encodeURIComponent(webhookId)}`,
  );
}

export async function getProjectSchedules(
  projectId: string,
  signal?: AbortSignal,
): Promise<ProjectSchedule[]> {
  const res = await apiClient.get<ProjectSchedule[]>(
    `/projects/${encodeURIComponent(projectId)}/schedules`,
    { signal },
  );
  return Array.isArray(res.data) ? res.data : [];
}

export async function createProjectSchedule(
  projectId: string,
  payload: CreateSchedulePayload,
): Promise<ProjectSchedule> {
  const res = await apiClient.post<ProjectSchedule>(
    `/projects/${encodeURIComponent(projectId)}/schedules`,
    payload,
  );
  return res.data;
}

export async function updateProjectSchedule(
  projectId: string,
  scheduleId: string,
  payload: UpdateSchedulePayload,
): Promise<ProjectSchedule> {
  const res = await apiClient.patch<ProjectSchedule>(
    `/projects/${encodeURIComponent(projectId)}/schedules/${encodeURIComponent(scheduleId)}`,
    payload,
  );
  return res.data;
}

export async function deleteProjectSchedule(
  projectId: string,
  scheduleId: string,
): Promise<void> {
  await apiClient.delete(
    `/projects/${encodeURIComponent(projectId)}/schedules/${encodeURIComponent(scheduleId)}`,
  );
}

export async function runProjectScheduleNow(
  projectId: string,
  scheduleId: string,
): Promise<RunScheduleResponse> {
  const res = await apiClient.post<RunScheduleResponse>(
    `/projects/${encodeURIComponent(projectId)}/schedules/${encodeURIComponent(scheduleId)}/run-now`,
  );
  return res.data;
}

export async function exportProjectSbom(projectId: string): Promise<SbomExportResult> {
  const filename = "sbom.cdx.json";
  const response = await apiClient.get<Blob>(
    `/projects/${encodeURIComponent(projectId)}/sbom`,
    { responseType: "blob" },
  );
  const blob =
    response.data instanceof Blob && response.data.type
      ? response.data
      : new Blob([response.data], { type: "application/vnd.cyclonedx+json" });
  downloadBlob(blob, filename);
  return {
    filename,
    componentsCount: parseHeaderCount(response.headers, "X-SBOM-Components"),
    vulnerabilitiesCount: parseHeaderCount(response.headers, "X-SBOM-Vulnerabilities"),
  };
}
