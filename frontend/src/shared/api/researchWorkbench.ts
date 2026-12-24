import { apiClient } from "./serverClient";

// ============ Mid-Flight Steering ============

export type TaskControlAction =
  | "PAUSE"
  | "RESUME"
  | "STEER"
  | "RUN_ENGINE"
  | "SKIP_ENGINE"
  | "CANCEL";

export interface TaskControlRequest {
  action: TaskControlAction;
  directive?: string;
  engine?: string;
  reason?: string;
}

export interface TaskControlEvent {
  id: string;
  task_id: string;
  project_id: string;
  actor_id: string | null;
  action: TaskControlAction;
  payload: Record<string, unknown> | null;
  status: string;
  applied_at: string | null;
  created_at: string;
}

export async function sendTaskControl(
  taskId: string,
  body: TaskControlRequest,
): Promise<TaskControlEvent> {
  const response = await apiClient.post<TaskControlEvent>(
    `/agent-tasks/${encodeURIComponent(taskId)}/control`,
    body,
  );
  return response.data;
}

export async function getTaskControlEvents(
  taskId: string,
  signal?: AbortSignal,
): Promise<TaskControlEvent[]> {
  const response = await apiClient.get<TaskControlEvent[]>(
    `/agent-tasks/${encodeURIComponent(taskId)}/control`,
    { signal },
  );
  return response.data;
}

// ============ FP Memory ============

export type MemoryDaysOption = 30 | 90 | 180;

export const MEMORY_DAYS_OPTIONS: readonly MemoryDaysOption[] = [30, 90, 180];

export const REMEMBER_FP_STATUSES = new Set([
  "false_positive",
  "rejected_fp",
  "accepted_risk",
  "wont_fix",
]);

export interface ReviewSubmitOptions {
  rememberFp?: boolean;
  memoryDays?: number;
}

export interface HistoricalReview {
  review_id: string;
  finding_kind: string;
  finding_id: string;
  task_id: string;
  to_status: string;
  note: string | null;
  reviewer_id: string | null;
  reviewed_tree_hash: string | null;
  current_tree_hash: string | null;
  code_changed: boolean;
  created_at: string;
  expires_at: string | null;
}

// ============ Patch Verification & Test Profiles ============

export type PatchVerificationOutcome =
  | "PATCH_APPLIED_NO_TESTS"
  | "TESTS_PASSED"
  | "REGRESSION_DETECTED"
  | "PATCH_NOT_APPLICABLE"
  | "NO_TEST_PROFILE"
  | "SANDBOX_UNAVAILABLE"
  | "TIMED_OUT"
  | "VERIFIED_FIX"
  | "FIX_INCOMPLETE"
  | "POC_NOT_REPRODUCED";

export interface TestProfilePreset {
  preset: string;
  docker_image: string;
  command_argv: string[];
  description: string;
}

export interface ProjectTestProfile {
  id: string;
  project_id?: string;
  name: string;
  preset?: string | null;
  docker_image: string;
  command_argv: string[];
  working_subdir?: string | null;
  timeout_seconds: number;
  network_disabled: boolean;
  enabled: boolean;
  created_at?: string;
  updated_at?: string;
}

export interface TestProfilesResponse {
  presets: TestProfilePreset[];
  profiles: ProjectTestProfile[];
}

export interface CreateTestProfileRequest {
  name: string;
  preset?: string;
  docker_image?: string;
  command_argv?: string[];
  working_subdir?: string;
  timeout_seconds?: number;
  network_disabled?: boolean;
  enabled?: boolean;
}

export interface VerifyPatchRequest {
  patch: string;
  profile_id?: string;
  preset?: string;
  finding_kind?: string;
  finding_id?: string;
  task_id?: string;
}

export interface VerifyDualProofRequest {
  patch: string;
  poc_script: string;
  poc_language?: string;
  profile_id?: string;
  preset?: string;
  finding_kind?: string;
  finding_id?: string;
  task_id?: string;
}

export interface ExportTaskPatchOptions {
  finding_id?: string;
  verified_only?: boolean;
}

export interface ExportTaskPatchResult {
  blob: Blob;
  filename: string;
}

export interface PatchVerificationRun {
  id: string;
  project_id: string;
  finding_kind: string | null;
  finding_id: string | null;
  task_id: string | null;
  profile_id: string | null;
  profile_name: string | null;
  actor_id: string | null;
  source_tree_hash: string | null;
  patch_sha256: string;
  outcome: PatchVerificationOutcome;
  verification_mode?: "tests_only" | "dual_proof" | string;
  poc_before_outcome?: string | null;
  poc_after_outcome?: string | null;
  poc_before_excerpt?: string | null;
  poc_after_excerpt?: string | null;
  exit_code: number | null;
  duration_ms: number | null;
  summary: string | null;
  stdout_excerpt: string | null;
  stderr_excerpt: string | null;
  created_at: string;
}

export async function getProjectTestProfiles(
  projectId: string,
  signal?: AbortSignal,
): Promise<TestProfilesResponse> {
  const response = await apiClient.get<TestProfilesResponse>(
    `/projects/${encodeURIComponent(projectId)}/test-profiles`,
    { signal },
  );
  return response.data;
}

export async function createProjectTestProfile(
  projectId: string,
  body: CreateTestProfileRequest,
): Promise<ProjectTestProfile> {
  const response = await apiClient.post<ProjectTestProfile>(
    `/projects/${encodeURIComponent(projectId)}/test-profiles`,
    body,
  );
  return response.data;
}

export async function deleteProjectTestProfile(
  projectId: string,
  profileId: string,
): Promise<{ deleted: boolean; id: string }> {
  const response = await apiClient.delete<{ deleted: boolean; id: string }>(
    `/projects/${encodeURIComponent(projectId)}/test-profiles/${encodeURIComponent(profileId)}`,
  );
  return response.data;
}

export async function verifyProjectPatch(
  projectId: string,
  body: VerifyPatchRequest,
): Promise<PatchVerificationRun> {
  const response = await apiClient.post<PatchVerificationRun>(
    `/projects/${encodeURIComponent(projectId)}/verify-patch`,
    body,
  );
  return response.data;
}

export async function verifyDualProof(
  projectId: string,
  body: VerifyDualProofRequest,
): Promise<PatchVerificationRun> {
  const response = await apiClient.post<PatchVerificationRun>(
    `/projects/${encodeURIComponent(projectId)}/verify-dual-proof`,
    body,
  );
  return response.data;
}

function parsePatchFilename(contentDisposition: unknown, fallback: string): string {
  if (typeof contentDisposition !== "string") return fallback;
  const match = contentDisposition.match(/filename\*?=(?:UTF-8'')?["']?([^;"'\r\n]+)["']?/i);
  if (!match || !match[1]) return fallback;
  const cleaned = match[1].replace(/[/\\]/g, "_").trim();
  return cleaned || fallback;
}

export async function exportTaskPatch(
  projectId: string,
  taskId: string,
  options?: ExportTaskPatchOptions,
): Promise<ExportTaskPatchResult> {
  const response = await apiClient.get<Blob>(
    `/projects/${encodeURIComponent(projectId)}/tasks/${encodeURIComponent(taskId)}/export-patch`,
    {
      params: {
        ...(options?.finding_id ? { finding_id: options.finding_id } : {}),
        verified_only: options?.verified_only ?? false,
      },
      responseType: "blob",
    },
  );
  const safeId = taskId.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 8) || "task";
  const filename = parsePatchFilename(
    response.headers["content-disposition"],
    `shadowlens-${safeId}.patch`,
  );
  const blob =
    response.data instanceof Blob && response.data.type
      ? response.data
      : new Blob([response.data], { type: "text/x-patch" });
  return { blob, filename };
}

export async function getProjectVerificationRuns(
  projectId: string,
  params?: { finding_id?: string; limit?: number },
  signal?: AbortSignal,
): Promise<PatchVerificationRun[]> {
  const response = await apiClient.get<PatchVerificationRun[]>(
    `/projects/${encodeURIComponent(projectId)}/verification-runs`,
    { params, signal },
  );
  return response.data;
}
