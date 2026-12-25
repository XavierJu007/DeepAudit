/**
 * Interactive Researcher Workbench API (Wave 11B)
 * Source code preview, grounded Audit Copilot, variant sweeping, PoC replay,
 * and regression pack generation.
 */

import { apiClient } from "./serverClient";
import type { PatchVerificationRun } from "./researchWorkbench";

// ============ Source Code Preview ============

export interface SourceLocationTarget {
  filePath: string;
  lineStart?: number;
  lineEnd?: number;
}

export interface SourceFileLine {
  line_no: number;
  text: string;
  highlighted?: boolean;
}

export interface SourceFileFindingRef {
  finding_id: string;
  title: string;
  severity: string;
  line_start: number;
  line_end?: number | null;
}

export interface SourceFileResponse {
  file_path: string;
  language: string;
  total_lines: number;
  start_line: number;
  end_line: number;
  lines: SourceFileLine[];
  finding_refs: SourceFileFindingRef[];
}

export async function fetchTaskSourceFile(
  taskId: string,
  path: string,
  start?: number,
  end?: number,
  signal?: AbortSignal,
): Promise<SourceFileResponse> {
  const response = await apiClient.get<SourceFileResponse>(
    `/agent-tasks/${encodeURIComponent(taskId)}/source-file`,
    {
      params: {
        path,
        ...(start != null ? { start } : {}),
        ...(end != null ? { end } : {}),
      },
      signal,
    },
  );
  return response.data;
}

// ============ Audit Copilot ============

export interface CopilotAskRequest {
  question: string;
  finding_id?: string | null;
  file_path?: string | null;
  line_start?: number | null;
  line_end?: number | null;
  allow_sandbox?: boolean;
  promote_findings?: boolean;
  thread_id?: string | null;
}

export interface CopilotToolCallSummary {
  name: string;
  summary: string;
}

export interface CopilotCitedLocation {
  file_path: string;
  line_start?: number | null;
  line_end?: number | null;
}

export interface CopilotPromotedFinding {
  id: string;
  title: string;
  severity: string;
  file_path: string;
  line_start?: number | null;
  line_end?: number | null;
}

export interface CopilotAskResponse {
  thread_id: string;
  answer: string;
  tool_calls: CopilotToolCallSummary[];
  cited_locations: CopilotCitedLocation[];
  promoted_findings: CopilotPromotedFinding[];
  created_at: string;
}

export interface CopilotHistoryMessage {
  id?: string;
  role: "user" | "assistant";
  content: string;
  thread_id?: string;
  finding_id?: string | null;
  file_path?: string | null;
  line_start?: number | null;
  line_end?: number | null;
  tool_calls?: CopilotToolCallSummary[];
  cited_locations?: CopilotCitedLocation[];
  promoted_findings?: CopilotPromotedFinding[];
  created_at?: string;
}

export interface CopilotHistoryResponse {
  task_id?: string;
  thread_id?: string | null;
  messages: CopilotHistoryMessage[];
}

export async function askAuditCopilot(
  taskId: string,
  body: CopilotAskRequest,
): Promise<CopilotAskResponse> {
  const response = await apiClient.post<CopilotAskResponse>(
    `/agent-tasks/${encodeURIComponent(taskId)}/copilot/ask`,
    body,
  );
  return response.data;
}

export async function getAuditCopilotHistory(
  taskId: string,
  signal?: AbortSignal,
): Promise<CopilotHistoryResponse> {
  const response = await apiClient.get<CopilotHistoryResponse>(
    `/agent-tasks/${encodeURIComponent(taskId)}/copilot/history`,
    { signal },
  );
  return response.data;
}

// ============ Variant Sweep ============

export interface VariantSweepRequest {
  include_sibling_projects?: boolean;
  custom_pattern?: string | null;
  max_matches?: number;
}

export interface VariantSweepMatch {
  project_id: string;
  project_name: string;
  file_path: string;
  line_start: number;
  line_end?: number | null;
  snippet: string;
  score: number;
}

export interface VariantSweepResponse {
  pattern_used: string;
  engine: "ast_grep" | "regex_index" | string;
  matches: VariantSweepMatch[];
  promoted_count: number;
}

export async function runVariantSweep(
  taskId: string,
  findingId: string,
  body: VariantSweepRequest = {},
): Promise<VariantSweepResponse> {
  const response = await apiClient.post<VariantSweepResponse>(
    `/agent-tasks/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(findingId)}/variant-sweep`,
    body,
  );
  return response.data;
}

// ============ PoC Replay ============

export type PocReplayMode = "sandbox" | "http_target";

export interface PocReplayRequest {
  mode: PocReplayMode;
  script_content?: string;
  script_language?: string;
  method?: string;
  url?: string;
  headers?: Record<string, string>;
  body?: string;
  baseline_body?: string;
  follow_redirects?: boolean;
}

export interface SandboxProvenance {
  image?: string | null;
  network_mode?: string | null;
  user?: string | null;
  cap_drop?: string[];
  command?: string[];
  exit_code?: number | null;
  [key: string]: unknown;
}

export interface PocReplayResponse {
  mode: PocReplayMode;
  ok: boolean;
  elapsed_ms: number;
  exit_code?: number | null;
  stdout?: string;
  stderr?: string;
  sandbox_provenance?: SandboxProvenance | Record<string, unknown> | null;
  status_code?: number | null;
  headers?: Record<string, string>;
  response_headers?: Record<string, string>;
  body?: string;
  response_body?: string;
  body_truncated?: boolean;
  truncated?: boolean;
  baseline_status_code?: number | null;
  diff?: string | null;
  warning?: string | null;
  error?: string | null;
}

export async function replayFindingPoc(
  taskId: string,
  findingId: string,
  body: PocReplayRequest,
): Promise<PocReplayResponse> {
  const response = await apiClient.post<PocReplayResponse>(
    `/agent-tasks/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(findingId)}/replay`,
    body,
  );
  return response.data;
}

// ============ Regression Pack ============

export interface RegressionPackRequest {
  verify_in_sandbox?: boolean;
}

export interface RegressionPackResponse {
  finding_id?: string;
  language?: string;
  test_language?: string;
  framework?: string | null;
  test_filename: string;
  test_code: string;
  fix_diff: string;
  pr_markdown: string;
  dual_proof_result?: PatchVerificationRun | Record<string, unknown> | null;
  dual_proof_skipped_reason?: string | null;
}

export async function generateRegressionPack(
  taskId: string,
  findingId: string,
  body: RegressionPackRequest = {},
): Promise<RegressionPackResponse> {
  const response = await apiClient.post<RegressionPackResponse>(
    `/agent-tasks/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(findingId)}/regression-pack`,
    body,
  );
  return response.data;
}
