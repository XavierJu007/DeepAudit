import { apiClient } from "./serverClient";

// ============ Task Telemetry Heatmap ============

export interface TelemetryStageBreakdownItem {
  stage: string;
  duration_ms: number;
  tokens_total: number;
  tokens_prompt: number;
  tokens_completion: number;
  tokens_cached: number;
  node_count: number;
}

export interface TelemetryRoleBreakdownItem {
  role: string;
  duration_ms: number;
  tokens_total: number;
  tokens_prompt: number;
  tokens_completion: number;
  tokens_cached: number;
  node_count: number;
}

export interface TelemetrySliceHeatmapItem {
  slice_id: string;
  slice_key: string;
  title: string;
  status: string;
  priority: string;
  duration_ms: number;
  tokens_total: number;
  findings_count: number;
  reused_memory: boolean;
}

export interface TelemetrySlowToolItem {
  tool_name: string;
  call_count: number;
  avg_ms: number;
  p95_ms: number;
  max_ms: number;
  timeout_count: number;
  error_count: number;
}

export interface TelemetryEfficiencySummary {
  tokens_per_active_finding: number | null;
  cache_hit_ratio: number;
  slices_skipped_memory: number;
  estimated_tokens_saved: number;
  memory_cache_hits: number;
  memory_reused_files: number;
}

export interface TaskTelemetryHeatmap {
  task_id: string;
  status: string;
  duration_ms: number;
  tokens_used: number;
  tokens_prompt: number;
  tokens_completion: number;
  tokens_cached: number;
  stage_breakdown: TelemetryStageBreakdownItem[];
  role_breakdown: TelemetryRoleBreakdownItem[];
  slice_heatmap: TelemetrySliceHeatmapItem[];
  slow_tools: TelemetrySlowToolItem[];
  efficiency: TelemetryEfficiencySummary;
}

// ============ Benchmark Lab (Mode A: Offline Deterministic) ============

export interface BenchmarkLanguageMetrics {
  total: number;
  tp: number;
  fn: number;
  tn: number;
  fp: number;
  recall: number;
  precision: number;
  guard_precision: number;
}

export interface BenchmarkCallChainFailedCase {
  case_id: string;
  family: string;
  issues: string[];
}

export interface BenchmarkCallChainResult {
  total_cases: number;
  vulnerable_cases: number;
  negative_controls: number;
  tp: number;
  fn: number;
  tn: number;
  fp: number;
  recall: number;
  precision: number;
  guard_precision: number;
  runtime_seconds: number;
  per_language: Record<string, BenchmarkLanguageMetrics>;
  failed_cases: BenchmarkCallChainFailedCase[];
}

export interface BenchmarkSmokeCheck {
  id: string;
  name: string;
  passed: boolean;
  duration_ms: number;
  detail: string;
}

export interface BenchmarkRunSummary {
  passed_checks: number;
  total_checks: number;
  smoke_passed: number;
  smoke_total: number;
  all_passed: boolean;
}

export type BenchmarkSuite = "offline" | "v14_cve_corpus" | "all";

export interface BenchmarkV14StackMetrics {
  tp: number;
  fn: number;
  tn: number;
  fp: number;
  precision: number;
  recall: number;
  f1: number;
}

export interface BenchmarkV14MatchedTp {
  id: string;
  stack: string;
  category?: string;
  severity?: string;
  detector_kind?: string;
  file_path?: string;
}

export interface BenchmarkV14FalsePositive {
  id: string;
  stack: string;
  kind?: string;
  file_path?: string;
  reason?: string;
}

export interface BenchmarkV14CorpusMetrics {
  total_true_positives: number;
  total_negative_controls: number;
  total_truth_probes: number;
  tp: number;
  fn: number;
  tn: number;
  fp: number;
  precision: number;
  recall: number;
  f1: number;
  high_crit_recall: number;
  negative_control_fp_rate: number;
  truth_conflict_catch_rate: number;
  second_order_recall: number;
  business_logic_recall: number;
  gadget_recall: number;
  fullstack_gap_recall: number;
  per_stack: Record<string, BenchmarkV14StackMetrics>;
  matched_tps?: BenchmarkV14MatchedTp[];
  missed_tps?: BenchmarkV14MatchedTp[];
  false_positives?: BenchmarkV14FalsePositive[];
  duration_ms?: number;
}

export interface BenchmarkV26BucketMetrics {
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  total_tps: number;
  decoy_count: number;
  decoy_rejected: number;
  recall: number;
  precision: number;
  f1: number;
  fp_decoy_rejection_rate: number;
}

export interface BenchmarkV26OverallMetrics extends BenchmarkV26BucketMetrics {
  duration_ms?: number;
}

export interface BenchmarkV26FailedCase {
  case_id: string;
  domain: string;
  language: string;
  analyzer?: string;
  kind?: string;
  detail?: string;
}

export interface BenchmarkV26Delta {
  recall_delta: number;
  precision_delta: number;
  f1_delta: number;
  fp_rejection_delta: number;
  prior_run_id: string;
}

export interface BenchmarkV26AdversarialMetrics {
  per_domain: Record<string, BenchmarkV26BucketMetrics>;
  per_language: Record<string, BenchmarkV26BucketMetrics>;
  per_analyzer?: Record<string, BenchmarkV26BucketMetrics>;
  overall: BenchmarkV26OverallMetrics;
  failed_cases?: BenchmarkV26FailedCase[];
  passed: boolean;
  delta_vs_prior?: BenchmarkV26Delta | null;
}

export interface OfflineBenchmarkRun {
  run_id: string;
  created_at: string;
  suite?: BenchmarkSuite;
  status: "passed" | "failed" | string;
  duration_ms: number;
  call_chain: BenchmarkCallChainResult;
  smoke_checks: BenchmarkSmokeCheck[];
  v14_corpus?: BenchmarkV14CorpusMetrics | null;
  v26_adversarial?: BenchmarkV26AdversarialMetrics | null;
  summary: BenchmarkRunSummary;
}

export interface BenchmarkLabRunsResponse {
  runs: OfflineBenchmarkRun[];
  running: boolean;
  max_history?: number;
}

// ============ Benchmark Lab (Mode B: Model / Prompt A/B Comparison) ============

export interface BenchmarkComparisonGroup {
  model: string;
  prompt_template_name: string;
  audit_profile: string;
  engine_mode: string;
  runs_count: number;
  completed_count: number;
  active_findings: number;
  rejected_fp_count: number;
  fp_reject_rate: number;
  dynamic_verified_count: number;
  dynamic_proof_rate: number;
  total_tokens: number;
  tokens_per_finding: number | null;
  avg_duration_ms: number;
  memory_skipped_slices: number;
}

export interface BenchmarkComparisonResponse {
  groups: BenchmarkComparisonGroup[];
  total_tasks_analyzed: number;
}

export interface BenchmarkComparisonParams {
  project_id?: string;
  limit?: number;
}

// ============ Sandbox GC ============

export interface CleanupManagedSandboxesResult {
  containers_removed: number;
  volumes_removed: number;
  temp_dirs_removed: number;
  errors: string[];
}

// ============ API Wrappers ============

export async function getTaskTelemetryHeatmap(
  taskId: string,
  signal?: AbortSignal,
): Promise<TaskTelemetryHeatmap> {
  const res = await apiClient.get<TaskTelemetryHeatmap>(
    `/agent-tasks/${encodeURIComponent(taskId)}/telemetry-heatmap`,
    { signal },
  );
  return res.data;
}

export async function getBenchmarkLabRuns(
  signal?: AbortSignal,
  suite?: BenchmarkSuite,
): Promise<BenchmarkLabRunsResponse> {
  const res = await apiClient.get<BenchmarkLabRunsResponse>("/benchmark-lab/runs", {
    params: suite ? { suite } : undefined,
    signal,
  });
  return res.data;
}

export async function runOfflineBenchmark(suite?: BenchmarkSuite): Promise<OfflineBenchmarkRun> {
  const res = await apiClient.post<OfflineBenchmarkRun>(
    "/benchmark-lab/run-offline",
    undefined,
    suite ? { params: { suite } } : undefined,
  );
  return res.data;
}

export async function getBenchmarkComparison(
  params?: BenchmarkComparisonParams,
  signal?: AbortSignal,
): Promise<BenchmarkComparisonResponse> {
  const cleanParams: Record<string, string | number> = {};
  if (params?.project_id && params.project_id.trim()) {
    cleanParams.project_id = params.project_id.trim();
  }
  if (typeof params?.limit === "number" && Number.isFinite(params.limit) && params.limit > 0) {
    cleanParams.limit = Math.floor(params.limit);
  }
  const res = await apiClient.get<BenchmarkComparisonResponse>("/benchmark-lab/compare", {
    params: Object.keys(cleanParams).length > 0 ? cleanParams : undefined,
    signal,
  });
  return res.data;
}

export async function cleanupManagedSandboxes(
  maxAgeSeconds?: number,
): Promise<CleanupManagedSandboxesResult> {
  const params =
    typeof maxAgeSeconds === "number" && Number.isFinite(maxAgeSeconds) && maxAgeSeconds >= 0
      ? { max_age_seconds: maxAgeSeconds }
      : undefined;
  const res = await apiClient.post<CleanupManagedSandboxesResult>(
    "/system/sandboxes/cleanup",
    undefined,
    { params },
  );
  return res.data;
}
