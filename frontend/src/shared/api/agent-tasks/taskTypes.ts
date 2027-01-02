/**
 * Agent Task payload, summary, diff, regression comparison, and slice expansion types.
 */

import type {
  AuditDomain,
  AuditProfile,
  EngineMode,
  EnsembleConfig,
  EnsembleSummary,
  LiveVerificationConfig,
} from "./coreTypes";
import type {
  AttackSurfaceSummary,
  BusinessLogicHypothesesSummary,
  ComposedAttackChain,
  EntrypointReconciliation,
  FrameworkTruthSummary,
  FullstackGapsSummary,
  GadgetReachabilitySummary,
  LiveAuthzProbeSummary,
  LiveConfirmationGateSummary,
  ProjectSecurityMap,
  ScanBreakdown,
  SecondOrderBridgesSummary,
  StageTelemetry,
} from "./surfaceTypes";

export interface BaselineDiffResult {
  new_in_diff: Array<Record<string, unknown>>;
  out_of_cone_new: Array<Record<string, unknown>>;
  fixed_since_baseline: Array<Record<string, unknown>>;
  persistent: Array<Record<string, unknown>>;
  regressed: Array<Record<string, unknown>>;
  summary: Record<string, unknown>;
}

export interface AgentTaskDiffResponse {
  baseline_diff?: BaselineDiffResult;
  [key: string]: unknown;
}

export interface RegressionComparisonItem {
  fingerprint: string;
  id: string;
  title: string;
  vulnerability_type: string;
  severity: string;
  cwe_id?: string | null;
  file_path?: string | null;
  line_start?: number | null;
  verification_tier?: string | null;
  status?: string | null;
  has_verified_patch: boolean;
  inherited_from_task_id?: string | null;
}

export interface TaskComparisonResponse {
  project_id: string;
  base_task_id: string;
  target_task_id: string;
  snapshot_id: string | null;
  summary: {
    new_count: number;
    fixed_count: number;
    persisted_count: number;
    reopened_count: number;
    verified_patch_count: number;
    reused_slices: number;
    impacted_slices: number;
    by_severity: Record<string, number>;
    by_cwe: Record<string, number>;
  };
  new: RegressionComparisonItem[];
  fixed: RegressionComparisonItem[];
  persisted: RegressionComparisonItem[];
  reopened: RegressionComparisonItem[];
}

export interface RegressionSnapshotSummary {
  id: string;
  base_task_id: string;
  target_task_id: string;
  new_count: number;
  fixed_count: number;
  persisted_count: number;
  reopened_count: number;
  verified_patch_count: number;
  summary: Record<string, unknown>;
  created_at: string;
}

export interface ProjectRegressionsResponse {
  project_id: string;
  items: RegressionSnapshotSummary[];
  total: number;
}

export interface VerifyChainLiveResponse {
  chain_id?: string;
  verification_status?: "live_verified" | "static_hypothesis" | string | null;
  live_verified?: boolean | null;
  confidence?: number | string | null;
  live_chain_evidence?: Record<string, unknown> | Array<Record<string, unknown>> | string | null;
  [key: string]: unknown;
}

export interface AgentTaskRepoStats {
  scan_breakdown?: ScanBreakdown | null;
  project_map?: ProjectSecurityMap | null;
  entrypoint_reconciliation?: EntrypointReconciliation | null;
  high_risk_flows?: string[] | null;
  stage_telemetry?: StageTelemetry | null;
  composed_attack_chains?: ComposedAttackChain[] | null;
  framework_truth?: FrameworkTruthSummary | null;
  live_authz_probe?: LiveAuthzProbeSummary | null;
  second_order_bridges?: SecondOrderBridgesSummary | null;
  business_logic_hypotheses?: BusinessLogicHypothesesSummary | null;
  gadget_reachability?: GadgetReachabilitySummary | null;
  fullstack_gaps?: FullstackGapsSummary | null;
  live_confirmation_gate?: LiveConfirmationGateSummary | null;
  ensemble_summary?: EnsembleSummary | null;
  quality_hotspots?: Record<string, unknown> | null;
  performance_hotspots?: Record<string, unknown> | null;
  [key: string]: unknown;
}

export interface AgentTask {
  id: string;
  project_id: string;
  name: string | null;
  description: string | null;
  task_type: string;
  status: string;
  current_phase: string | null;
  current_step: string | null;
  engine_version: "v1" | "v2";
  engine_mode: EngineMode;
  audit_profile: AuditProfile;
  audit_domain?: AuditDomain;
  suppressed_findings_count?: number;
  max_concurrency: number;
  auto_resume?: boolean;
  dual_critic_high_severity?: boolean;
  force_full_reaudit?: boolean;
  role_models?: Record<string, Record<string, string>> | null;
  ensemble_config?: EnsembleConfig | null;
  live_verification?: LiveVerificationConfig | null;
  token_budget?: number | null;
  max_cost_usd?: number | null;
  timeout_seconds?: number | null;
  commit_sha?: string | null;
  diff_base?: string | null;
  provenance?: Record<string, unknown> | null;
  repo_stats: AgentTaskRepoStats | null;
  attack_surface_summary: AttackSurfaceSummary | null;
  slices_total: number;
  slices_completed: number;
  signals_total: number;
  signals_triaged: number;
  findings_rejected_fp: number;
  tokens_prompt: number;
  tokens_completion: number;
  tokens_cached: number;
  estimated_cost_usd: number | null;

  // 统计
  total_files: number;
  indexed_files: number;
  analyzed_files: number;
  files_with_findings: number;  // 有漏洞发现的文件数
  total_chunks: number;
  findings_count: number;
  verified_count: number;
  false_positive_count: number;

  // Agent 统计
  total_iterations: number;
  tool_calls_count: number;
  tokens_used: number;

  // 严重程度统计
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;

  // 评分
  quality_score: number;
  security_score: number | null;

  // 时间
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  active_duration_ms?: number | null;
  run_started_at?: string | null;

  // 进度
  progress_percentage: number;

  // 配置
  audit_scope: Record<string, unknown> | null;
  target_vulnerabilities: string[] | null;
  verification_level: string | null;
  exclude_patterns: string[] | null;
  target_files: string[] | null;

  // 错误信息
  error_message: string | null;
}

export interface CreateAgentTaskRequest {
  project_id: string;
  engine_mode?: EngineMode;
  audit_profile?: AuditProfile;
  audit_domain?: AuditDomain;
  max_concurrency?: number;
  name?: string;
  description?: string;
  audit_scope?: Record<string, unknown>;
  target_vulnerabilities?: string[];
  verification_level?: "analysis_only" | "sandbox" | "generate_poc";
  branch_name?: string;
  diff_base?: string | null;
  exclude_patterns?: string[];
  target_files?: string[];
  max_iterations?: number;
  token_budget?: number;
  max_cost_usd?: number | null;
  timeout_seconds?: number;
  auto_dual_proof?: boolean;
  auto_resume?: boolean;
  dual_critic_high_severity?: boolean;
  force_full_reaudit?: boolean;
  role_models?: Record<string, Record<string, string>> | null;
  ensemble_config?: EnsembleConfig | null;
  live_verification?: LiveVerificationConfig | null;
  output_language?: string;
  prompt_template_id?: string;
}

export interface AgentTaskSummary {
  task_id: string;
  status: string;
  audit_domain?: AuditDomain;
  progress_percentage: number;
  security_score: number;
  quality_score: number;
  quality_hotspots?: Record<string, unknown> | null;
  performance_hotspots?: Record<string, unknown> | null;
  statistics: {
    total_files: number;
    indexed_files: number;
    analyzed_files: number;
    files_with_findings: number;
    total_chunks: number;
    findings_count: number;
    verified_count: number;
    false_positive_count: number;
  };
  severity_distribution: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  vulnerability_types: Record<string, { total: number; verified: number }>;
  duration_seconds: number | null;
}

export interface ExpandAgentTaskSlicesRequest {
  slice_ids?: string[];
  file_paths?: string[];
}

export interface ExpandAgentTaskSlicesResponse {
  task_id: string;
  expanded_slice_ids: string[];
  status: string;
  message?: string;
}
