/**
 * Agent Task lifecycle, telemetry, tree, checkpoints, comparison, and report API functions.
 */

import { uiLocale } from "@/i18n";
import { downloadBlob } from "@/shared/utils/utils";
import { isAxiosError } from "axios";
import { apiClient } from "../serverClient";
import type {
  AgentCheckpoint,
  AgentTreeResponse,
  AuditBlackboardNote,
  AuditSastSignal,
  AuditSlice,
  CheckpointDetail,
} from "./coreTypes";
import type {
  AgentTask,
  AgentTaskDiffResponse,
  AgentTaskSummary,
  CreateAgentTaskRequest,
  ExpandAgentTaskSlicesRequest,
  ExpandAgentTaskSlicesResponse,
  ProjectRegressionsResponse,
  TaskComparisonResponse,
  VerifyChainLiveResponse,
} from "./taskTypes";

/**
 * 创建 Agent 审计任务
 */
export async function createAgentTask(data: CreateAgentTaskRequest): Promise<AgentTask> {
  const response = await apiClient.post("/agent-tasks/", data);
  return response.data;
}

/**
 * 获取 Agent 任务列表
 */
export async function getAgentTasks(params?: {
  project_id?: string;
  status?: string;
  skip?: number;
  limit?: number;
}): Promise<AgentTask[]> {
  const response = await apiClient.get("/agent-tasks/", { params });
  return response.data;
}

/**
 * 获取 Agent 任务详情
 */
export async function getAgentTask(taskId: string): Promise<AgentTask> {
  const response = await apiClient.get(`/agent-tasks/${encodeURIComponent(taskId)}`);
  return response.data;
}

/**
 * 启动 Agent 任务
 */
export async function startAgentTask(taskId: string): Promise<{ message: string; task_id: string }> {
  const response = await apiClient.post(`/agent-tasks/${encodeURIComponent(taskId)}/start`);
  return response.data;
}

export async function resumeAgentTask(taskId: string, body?: {
  checkpoint_id?: string; token_budget?: number; additional_token_budget?: number; timeout_seconds?: number;
}): Promise<{ message: string; task_id: string; token_budget?: number | null }> {
  const response = await apiClient.post(`/agent-tasks/${encodeURIComponent(taskId)}/resume`, body);
  return response.data;
}

export async function expandAgentTaskSlices(
  taskId: string,
  body: ExpandAgentTaskSlicesRequest,
): Promise<ExpandAgentTaskSlicesResponse> {
  const response = await apiClient.post<ExpandAgentTaskSlicesResponse>(
    `/agent-tasks/${encodeURIComponent(taskId)}/expand-slices`,
    body,
  );
  return response.data;
}

/**
 * 取消 Agent 任务
 */
export async function cancelAgentTask(taskId: string): Promise<{ message: string; task_id: string }> {
  const response = await apiClient.post(`/agent-tasks/${encodeURIComponent(taskId)}/cancel`);
  return response.data;
}

export async function getAgentSlices(taskId: string): Promise<AuditSlice[]> {
  const response = await apiClient.get(`/agent-tasks/${encodeURIComponent(taskId)}/slices`);
  return response.data;
}

export async function getAgentSignals(taskId: string, params?: {
  tool_name?: string;
  triage_status?: string;
  severity?: string;
  skip?: number;
  limit?: number;
}): Promise<AuditSastSignal[]> {
  const response = await apiClient.get(`/agent-tasks/${encodeURIComponent(taskId)}/signals`, { params });
  return response.data;
}

export async function getAgentBlackboard(taskId: string, noteType?: string): Promise<AuditBlackboardNote[]> {
  const response = await apiClient.get(`/agent-tasks/${encodeURIComponent(taskId)}/blackboard`, {
    params: noteType ? { note_type: noteType } : undefined,
  });
  return response.data;
}

/**
 * 按需触发组合攻击链实机验证 (v14)
 */
export async function verifyChainLive(
  taskId: string,
  chainId: string,
  body?: { mode?: "managed_stack" | "external_staging"; staging_url?: string },
): Promise<VerifyChainLiveResponse> {
  const response = await apiClient.post<VerifyChainLiveResponse>(
    `/agent-tasks/${encodeURIComponent(taskId)}/chains/${encodeURIComponent(chainId)}/verify-live`,
    body ?? {},
  );
  return response.data;
}

/**
 * 获取任务相对于基线任务的 diff 与 baseline_diff 分类结果 (v14)
 */
export async function getAgentTaskDiff(
  taskId: string,
  baselineTaskId?: string,
  signal?: AbortSignal,
): Promise<AgentTaskDiffResponse> {
  const response = await apiClient.get<AgentTaskDiffResponse>(
    `/agent-tasks/${encodeURIComponent(taskId)}/diff`,
    {
      params: baselineTaskId ? { baseline_task_id: baselineTaskId } : undefined,
      signal,
    },
  );
  return response.data;
}

/**
 * 对比目标任务与基线任务的漏洞回归状态 (v31)
 */
export async function compareAgentTasks(
  taskId: string,
  baselineTaskId: string,
  signal?: AbortSignal,
): Promise<TaskComparisonResponse> {
  const response = await apiClient.get<TaskComparisonResponse>(
    `/agent-tasks/${encodeURIComponent(taskId)}/compare/${encodeURIComponent(baselineTaskId)}`,
    { signal },
  );
  return response.data;
}

/**
 * 获取项目历史回归快照列表 (v31)
 */
export async function listProjectRegressions(
  projectId: string,
  signal?: AbortSignal,
): Promise<ProjectRegressionsResponse> {
  const response = await apiClient.get<ProjectRegressionsResponse>(
    `/agent-tasks/projects/${encodeURIComponent(projectId)}/regressions`,
    { signal },
  );
  return response.data;
}

/**
 * 获取任务摘要
 */
export async function getAgentTaskSummary(taskId: string): Promise<AgentTaskSummary> {
  const response = await apiClient.get(`/agent-tasks/${encodeURIComponent(taskId)}/summary`);
  return response.data;
}

// ============ Agent Tree API Functions ============

/**
 * 获取任务的 Agent 树结构
 */
export async function getAgentTree(taskId: string, legacy = false): Promise<AgentTreeResponse> {
  try {
    return (await apiClient.get(`/agent-tasks/${encodeURIComponent(taskId)}/tree`)).data;
  } catch (error) {
    if (!legacy || !isAxiosError(error) || error.response?.status !== 404) throw error;
    return (await apiClient.get(`/agent-tasks/${encodeURIComponent(taskId)}/agent-tree`)).data;
  }
}

/**
 * 获取任务的检查点列表
 */
export async function getAgentCheckpoints(
  taskId: string,
  params?: { agent_id?: string; limit?: number }
): Promise<AgentCheckpoint[]> {
  const response = await apiClient.get(`/agent-tasks/${encodeURIComponent(taskId)}/checkpoints`, { params });
  return response.data;
}

/**
 * 获取检查点详情
 */
export async function getCheckpointDetail(
  taskId: string,
  checkpointId: string
): Promise<CheckpointDetail> {
  const response = await apiClient.get(`/agent-tasks/${encodeURIComponent(taskId)}/checkpoints/${encodeURIComponent(checkpointId)}`);
  return response.data;
}

/**
 * 下载 Agent 任务报告
 */
export async function downloadAgentReport(taskId: string, format: "markdown" | "json" = "markdown"): Promise<void> {
  const response = await apiClient.get(`/agent-tasks/${encodeURIComponent(taskId)}/report`, {
    params: { format, locale: uiLocale() },
    responseType: "blob",
  });

  // Calculate filename
  let filename = `audit-report-${taskId.slice(0, 8)}.md`;
  if (format === "json") {
    filename = `audit-report-${taskId.slice(0, 8)}.json`;
  }

  // Try to get filename from header
  const contentDisposition = response.headers["content-disposition"];
  if (contentDisposition) {
    const match = contentDisposition.match(/filename=(.+)/);
    if (match && match[1]) filename = match[1].replace(/['"]/g, ""); // Remove quotes if present
  }

  downloadBlob(new Blob([response.data]), filename);
}
