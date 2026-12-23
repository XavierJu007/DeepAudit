import { apiClient } from "./serverClient";
import { downloadBlob } from "@/shared/utils/utils";

export type DiffTaskKind = "audit" | "agent";

export interface DiffFindingItem {
  id: string;
  fingerprint: string;
  title: string;
  severity: string;
  category: string | null;
  cwe_id: string | null;
  file_path: string;
  line_start: number | null;
  line_end: number | null;
  status: string | null;
  grounding_status: string | null;
  critic_verdict: string | null;
  code_snippet: string | null;
}

export interface TaskDiffSummary {
  baseline_total: number;
  current_total: number;
  new_count: number;
  fixed_count: number;
  persistent_count: number;
  by_severity_new: Record<string, number>;
  by_severity_fixed: Record<string, number>;
}

export interface TaskDiffResponse {
  baseline_task_id: string | null;
  current_task_id: string | null;
  summary: TaskDiffSummary;
  new_findings: DiffFindingItem[];
  fixed_findings: DiffFindingItem[];
  persistent_findings: DiffFindingItem[];
}

function taskBasePath(kind: DiffTaskKind, taskId: string): string {
  const encodedId = encodeURIComponent(taskId);
  return kind === "agent" ? `/agent-tasks/${encodedId}` : `/tasks/${encodedId}`;
}

export async function getTaskDiff(
  kind: DiffTaskKind,
  taskId: string,
  baselineTaskId?: string,
  signal?: AbortSignal,
): Promise<TaskDiffResponse> {
  const response = await apiClient.get<TaskDiffResponse>(`${taskBasePath(kind, taskId)}/diff`, {
    params: baselineTaskId ? { baseline_task_id: baselineTaskId } : undefined,
    signal,
  });
  return response.data;
}

export async function downloadTaskSarif(kind: DiffTaskKind, taskId: string): Promise<void> {
  const response = await apiClient.get<Blob>(`${taskBasePath(kind, taskId)}/export/sarif`, {
    responseType: "blob",
  });
  const blob =
    response.data instanceof Blob && response.data.type
      ? response.data
      : new Blob([response.data], { type: "application/sarif+json" });
  const safeId = taskId.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 64) || "task";
  downloadBlob(blob, `shadowlens-${kind}-${safeId}.sarif`);
}
