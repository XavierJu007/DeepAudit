import { apiClient } from "./serverClient";
import type { AuditDomain, IssueDomain } from "./agentTasks";

export type SuppressionStatus = "false_positive" | "accepted_risk" | "wont_fix";

export interface SuppressionRule {
  id: string;
  project_id: string;
  fingerprint: string;
  status: SuppressionStatus;
  reason: string;
  expires_at: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
  finding_title: string;
  file_path: string;
  rule_type: string;
  issue_domain: IssueDomain;
}

export interface SuppressionListResponse {
  project_id: string;
  items: SuppressionRule[];
  total: number;
}

export interface SuppressionUpsertPayload {
  fingerprint?: string;
  task_id?: string;
  finding_id?: string;
  status: SuppressionStatus;
  reason?: string;
  expires_at?: string | null;
  finding_title?: string;
  file_path?: string;
  rule_type?: string;
  issue_domain?: IssueDomain;
}

export interface DeleteSuppressionResponse {
  deleted: boolean;
  id: string;
}

export interface HealthTrendPoint {
  task_id: string;
  created_at: string | null;
  audit_domain: AuditDomain;
  status: string;
  active_count: number;
  suppressed_count: number;
  by_severity: Record<string, number>;
  by_domain: Record<string, number>;
}

export interface HealthTrendResponse {
  project_id: string;
  points: HealthTrendPoint[];
}

export type ReachabilityStatus =
  | "reachable_confirmed"
  | "imported_only"
  | "unreachable_dependency";

export interface ReachableScaSite {
  file_path: string;
  line: number;
  symbol?: string;
  snippet?: string;
}

export interface ReachableScaFinding {
  cve_id: string;
  ecosystem: string;
  package: string;
  installed_version: string;
  fixed_version: string;
  severity: string;
  summary: string;
  manifest_path: string;
  source: "curated" | "offline_db" | "osv_online" | string;
  reachability: ReachabilityStatus;
  import_sites: ReachableScaSite[];
  call_sites: ReachableScaSite[];
  vulnerable_symbols: string[];
}

export interface ReachableScaSummary {
  total_dependencies: number;
  total_vulnerabilities: number;
  reachable_confirmed: number;
  imported_only: number;
  unreachable_dependency: number;
  noise_reduction_pct: number;
  source_files_scanned: number;
}

export interface ReachableScaResponse {
  project_id: string;
  summary: ReachableScaSummary;
  findings: ReachableScaFinding[];
}

export interface GlobalReachableScaSummary {
  total_dependencies: number;
  total_vulnerabilities: number;
  reachable_confirmed: number;
  imported_only: number;
  unreachable_dependency: number;
  projects_with_sca: number;
}

export interface GlobalPriorityFinding {
  id: string;
  task_id: string;
  project_id: string;
  project_name: string;
  title: string;
  severity: string;
  issue_domain: IssueDomain;
  file_path: string;
  line_start: number | null;
  verification_tier: string;
}

export interface GovernanceOverviewResponse {
  total_projects: number;
  active_findings: number;
  suppressed_findings: number;
  suppression_reduction_pct: number;
  by_domain: Record<IssueDomain, number>;
  by_severity: Record<string, number>;
  reachable_sca_summary: GlobalReachableScaSummary;
  top_priority_findings: GlobalPriorityFinding[];
}

export async function getGovernanceOverview(
  signal?: AbortSignal,
): Promise<GovernanceOverviewResponse> {
  const res = await apiClient.get<GovernanceOverviewResponse>(
    "/projects/overview/governance",
    { signal },
  );
  return res.data;
}

export async function getProjectSuppressions(
  projectId: string,
  activeOnly = false,
  signal?: AbortSignal,
): Promise<SuppressionListResponse> {
  const res = await apiClient.get<SuppressionListResponse>(
    `/projects/${encodeURIComponent(projectId)}/suppressions`,
    { params: { active_only: activeOnly }, signal },
  );
  return res.data;
}

export async function upsertProjectSuppression(
  projectId: string,
  payload: SuppressionUpsertPayload,
): Promise<SuppressionRule> {
  const res = await apiClient.post<SuppressionRule>(
    `/projects/${encodeURIComponent(projectId)}/suppressions`,
    payload,
  );
  return res.data;
}

export async function deleteProjectSuppression(
  projectId: string,
  ruleId: string,
): Promise<DeleteSuppressionResponse> {
  const res = await apiClient.delete<DeleteSuppressionResponse>(
    `/projects/${encodeURIComponent(projectId)}/suppressions/${encodeURIComponent(ruleId)}`,
  );
  return res.data;
}

export async function getProjectHealthTrend(
  projectId: string,
  limit = 20,
  signal?: AbortSignal,
): Promise<HealthTrendResponse> {
  const res = await apiClient.get<HealthTrendResponse>(
    `/projects/${encodeURIComponent(projectId)}/health-trend`,
    { params: { limit }, signal },
  );
  return res.data;
}

export async function getProjectReachableSca(
  projectId: string,
  onlineOsv = false,
  signal?: AbortSignal,
): Promise<ReachableScaResponse> {
  const res = await apiClient.get<ReachableScaResponse>(
    `/projects/${encodeURIComponent(projectId)}/reachable-sca`,
    { params: { online_osv: onlineOsv }, signal },
  );
  return res.data;
}
