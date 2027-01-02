/**
 * Agent Finding query, triage, verification, patch validation, and rule distillation API functions.
 */

import i18n from "@/i18n";
import type { FindingReview } from "@/shared/types";
import { isAxiosError } from "axios";
import { apiClient } from "../serverClient";
import type { AgentFindingStatus } from "./coreTypes";
import type {
  AgentFinding,
  BlindReproduceRequest,
  BlindReproduceResponse,
  DistillRuleRequest,
  DistillRuleResponse,
  LocalizeFindingsResponse,
  PatchVerificationOutcome,
  SecurityMemoryResponse,
} from "./findingTypes";

export async function localizeAgentFindings(
  taskId: string,
  body?: { locale?: string; finding_ids?: string[]; force?: boolean }
): Promise<LocalizeFindingsResponse> {
  const response = await apiClient.post<LocalizeFindingsResponse>(
    `/agent-tasks/${encodeURIComponent(taskId)}/findings/localize`,
    body ?? {}
  );
  return response.data;
}

/**
 * 获取 Agent 任务发现列表
 */
export async function getAgentFindings(
  taskId: string,
  params?: {
    severity?: string;
    vulnerability_type?: string;
    is_verified?: boolean;
    include_rejected?: boolean;
    include_suppressed?: boolean;
    verification_tier?: string;
    critic_verdict?: string;
    skip?: number;
    limit?: number;
  }
): Promise<AgentFinding[]> {
  const response = await apiClient.get(`/agent-tasks/${encodeURIComponent(taskId)}/findings`, { params });
  return response.data;
}

/**
 * 获取单个发现详情
 */
export async function getAgentFinding(taskId: string, findingId: string): Promise<AgentFinding> {
  const response = await apiClient.get(`/agent-tasks/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(findingId)}`);
  return response.data;
}

/**
 * 更新发现状态
 */
export async function updateAgentFinding(
  taskId: string,
  findingId: string,
  data: {
    status?: AgentFindingStatus | string;
    note?: string;
    remember_fp?: boolean;
    memory_days?: number;
    triage_reason?: string;
    triage_note?: string;
    apply_to_project_baseline?: boolean;
    suppression_reason?: string;
    suppression_expires_at?: string | null;
  }
): Promise<AgentFinding | { finding_id: string; status: string; message?: string }> {
  const url = `/agent-tasks/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(findingId)}`;
  try {
    return (await apiClient.patch(url, data)).data;
  } catch (error) {
    // The legacy PATCH handler names human confirmation "verified".
    if (data.status !== "confirmed" || !isAxiosError(error) || error.response?.status !== 400 ||
        error.response.data?.detail !== i18n.t("common:invalidStatusConfirmed")) throw error;
    return (await apiClient.patch(url, { status: "verified" })).data;
  }
}

/**
 * 获取发现的人工复核历史记录
 */
export async function getAgentFindingReviews(
  taskId: string,
  findingId: string
): Promise<FindingReview[]> {
  const response = await apiClient.get<FindingReview[]>(
    `/agent-tasks/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(findingId)}/reviews`
  );
  return response.data;
}

/**
 * 按需触发单个发现的零源码实境盲测复现
 */
export async function blindReproduceAgentFinding(
  taskId: string,
  findingId: string,
  body?: BlindReproduceRequest
): Promise<BlindReproduceResponse> {
  const response = await apiClient.post<BlindReproduceResponse>(
    `/agent-tasks/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(findingId)}/blind-reproduce`,
    body ?? {}
  );
  return response.data;
}

/**
 * 在隔离沙箱中验证单个漏洞的修复补丁 (v14)
 */
export async function verifyFindingPatch(
  taskId: string,
  findingId: string,
  body?: { patch_diff?: string; run_tests?: boolean },
): Promise<PatchVerificationOutcome> {
  const response = await apiClient.post<PatchVerificationOutcome>(
    `/agent-tasks/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(findingId)}/verify-patch`,
    body ?? {},
  );
  return response.data;
}

/**
 * 将人工复核结论蒸馏导出至项目私有规则包 (v14)
 */
export async function distillFindingRule(
  taskId: string,
  findingId: string,
  body: DistillRuleRequest,
): Promise<DistillRuleResponse> {
  const response = await apiClient.post<DistillRuleResponse>(
    `/agent-tasks/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(findingId)}/distill-rule`,
    body,
  );
  return response.data;
}

/**
 * 获取任务关联的项目安全记忆 (v14)
 */
export async function getTaskSecurityMemory(
  taskId: string,
  signal?: AbortSignal,
): Promise<SecurityMemoryResponse> {
  const response = await apiClient.get<SecurityMemoryResponse>(
    `/agent-tasks/${encodeURIComponent(taskId)}/security-memory`,
    { signal },
  );
  return response.data;
}
