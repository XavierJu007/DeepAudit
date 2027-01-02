/**
 * Agent Tasks API
 * Agent 审计任务相关的 API 调用
 */

import i18n, { uiLocale } from "@/i18n";
import type { HistoricalReview } from "./researchWorkbench";
import type { FindingReview } from "@/shared/types";
import { downloadBlob } from "@/shared/utils/utils";
import { apiClient, getAccessToken, handleAuthExpired, SessionExpiredError } from "./serverClient";
import { isAxiosError } from "axios";
import { EventSourceParserStream } from "eventsource-parser/stream";

// ============ Types ============

export type EngineMode = "standard" | "deep_joern" | "deep_codeql";
export type AuditProfile = "quick" | "standard" | "deep" | "ensemble";
export type AuditDomain = "security" | "quality" | "performance" | "all";
export type IssueDomain = "security" | "quality" | "performance";

export interface EnsembleModelSpec {
  provider?: string;
  model?: string;
  baseUrl?: string;
  apiKey?: string;
  reasoningEffort?: string;
  label?: string;
  hasApiKey?: boolean;
}

export interface EnsembleConfig {
  pass_count: number;
  execution_mode: "sequential" | "parallel";
  models: EnsembleModelSpec[];
}

export interface EnsembleFindingMeta {
  votes: number;
  total_passes: number;
  consensus_ratio?: number;
  consensus_level: "unanimous" | "majority" | "single_pass";
  passes: number[];
  models: string[];
  alternate_summaries?: string[];
  representative_pass?: number;
}

export interface EnsemblePassSummary {
  pass_index: number;
  label: string;
  provider: string;
  model: string;
  temperature: number;
  status: string;
  slices_completed: number;
  raw_findings: number;
  duration_ms: number;
  tokens_used: number;
}

export interface EnsembleSummary {
  pass_count: number;
  completed_passes: number;
  execution_mode: "sequential" | "parallel" | string;
  passes: EnsemblePassSummary[];
  raw_candidates_total?: number;
  merged_candidates_total?: number;
  unanimous_count?: number;
  majority_count?: number;
  single_pass_count?: number;
}
export type VerificationTier =
  | "tier_a_live_verified"
  | "tier_a_poc"
  | "tier_b_script"
  | "tier_c_static"
  | "legacy_verified"
  | "unreproducible"
  | "unverified";
export type LiveVerificationMode = "disabled" | "managed_stack" | "external_staging";
export type LiveVerificationSeverity = "critical" | "high" | "medium" | "low";
export type BlindReproVerdict =
  | "live_reproduced"
  | "unreproducible_likely_fp"
  | "report_incomplete"
  | "env_error"
  | "skipped";

export interface RoleCredentialSpec {
  username?: string;
  email?: string;
  password?: string;
  headers?: Record<string, string>;
  cookies?: Record<string, string>;
}

export type RoleCredentialSlot = "admin" | "user_a" | "user_b";
export type RoleCredentialsMap = Partial<Record<RoleCredentialSlot, RoleCredentialSpec>>;

export interface LiveVerificationConfig {
  mode: LiveVerificationMode;
  staging_url?: string | null;
  staging_credentials?: Record<string, string> | null;
  role_credentials?: RoleCredentialsMap | null;
  allow_private_staging?: boolean;
  trigger_severities?: LiveVerificationSeverity[];
  allow_dependency_cache?: boolean;
  max_steps_per_finding?: number;
  enable_enrichment_retry?: boolean;
  has_staging_credentials?: boolean;
  has_role_credentials?: boolean;
  configured_roles?: Array<RoleCredentialSlot | string>;
}

export interface BlindReproHttpRequest {
  method?: string;
  path?: string;
  headers?: Record<string, unknown>;
  params?: Record<string, unknown>;
  body?: unknown;
  cookies?: Record<string, unknown>;
}

export interface BlindReproHttpStep {
  step?: number;
  request?: BlindReproHttpRequest;
  method?: string;
  path?: string;
  status_code?: number;
  headers?: Record<string, unknown>;
  set_cookies?: string[];
  body_preview?: string;
  duration_ms?: number;
  error?: string | null;
}

export interface BlindReproResult {
  verdict: BlindReproVerdict | string;
  mode?: LiveVerificationMode | string;
  target_origin?: string | null;
  attempts?: number;
  attempt_count?: number;
  enrichment_used?: boolean;
  enriched?: boolean;
  model?: string | null;
  evidence_summary?: string;
  missing_info?: string[];
  missing_preconditions?: string[];
  root_cause_notes?: string | null;
  downgrade_reason?: string | null;
  error?: string | null;
  http_transcript?: BlindReproHttpStep[];
  duration_ms?: number;
  previous_verification_tier?: string | null;
  resulting_verification_tier?: string | null;
  has_role_credentials?: boolean;
  configured_roles?: Array<RoleCredentialSlot | string>;
  executed_at?: string;
  [key: string]: unknown;
}
export type CriticVerdict = "accepted" | "downgraded" | "rejected_fp";
export type AgentFindingStatus =
  | "new"
  | "needs_review"
  | "confirmed"
  | "verified"
  | "false_positive"
  | "accepted_risk"
  | "fixed"
  | "wont_fix"
  | "closed";

export interface EvidenceStep {
  step: number;
  role: string;
  file_path: string;
  line_start: number;
  line_end: number;
  symbol?: string | null;
  code_snippet?: string;
  explanation?: string;
}

export interface AuditSlice {
  id: string;
  task_id: string;
  slice_key: string;
  slice_type: string;
  title: string;
  priority: string;
  target_files: string[];
  entry_points: string[];
  signal_ids: string[];
  status: string;
  assigned_agent_id: string | null;
  findings_count: number;
  duration_ms: number | null;
}

export interface AuditSastSignal {
  id: string;
  task_id: string;
  tool_name: string;
  rule_id: string;
  cwe_id: string | null;
  severity: string;
  file_path: string;
  line_start: number;
  line_end: number | null;
  message: string;
  snippet: string | null;
  cluster_key: string | null;
  triage_status: string;
  linked_finding_id: string | null;
}

export interface AuditBlackboardNote {
  id: string;
  task_id: string;
  note_type: string;
  note_key: string;
  payload: Record<string, unknown>;
  author_agent_id: string | null;
  created_at: string;
}

export interface ScanBreakdownEntrypointDir {
  dir: string;
  count: number;
}

export interface ScanBreakdownDangerousOp {
  name: string;
  category: string;
  count: number;
}

export interface ScanBreakdownSignalRule {
  rule_id: string;
  label: string;
  files_count: number;
  hits: number;
  triaged: number;
}

export interface ScanBreakdown {
  files_scanned: number;
  entrypoints_total: number;
  entrypoint_dir_count: number;
  entrypoint_dirs: ScanBreakdownEntrypointDir[];
  dangerous_ops_total: number;
  dangerous_op_categories: number;
  dangerous_ops: ScanBreakdownDangerousOp[];
  signal_rules: ScanBreakdownSignalRule[];
}

export interface ProjectSecurityMapModule {
  name: string;
  files_count: number;
  entrypoints_count: number;
}

export interface ProjectSecurityMapRole {
  role: string;
  summary: string;
  evidence_refs?: string[];
}

export interface ProjectSecurityMapTrustBoundary {
  title: string;
  detail: string;
  file_path?: string | null;
  line?: number | null;
}

export interface ProjectSecurityMapAsset {
  label: string;
  detail: string;
  evidence_refs?: string[];
}

export interface ProjectSecurityMapControl {
  name: string;
  category?: string;
  scope?: string;
  file_path?: string | null;
  line?: number | null;
  status?: string;
}

export interface ProjectSecurityMap {
  source?: "phase0_static" | "architect" | string;
  system_overview?: string;
  modules?: ProjectSecurityMapModule[];
  roles_and_identities?: ProjectSecurityMapRole[];
  trust_boundaries?: ProjectSecurityMapTrustBoundary[];
  crown_jewels?: {
    data_and_storage?: ProjectSecurityMapAsset[];
    credentials_and_secrets?: ProjectSecurityMapAsset[];
  };
  security_controls?: ProjectSecurityMapControl[];
}

export interface EntrypointReconciliation {
  scanned_count: number;
  added_from_code: number;
  removed_non_entrypoints: number;
  final_audit_count: number;
  added_items?: string[];
  removed_items?: string[];
}

export interface StageTelemetryCriticFunnel {
  candidates: number;
  hard_gate_passed: number;
  accepted: number;
  downgraded: number;
  rejected_fp: number;
  arbitrated: number;
}

export interface StageTelemetryVerificationBreakdown {
  tier_a_live_verified?: number;
  tier_a_poc: number;
  tier_b_script: number;
  tier_c_static: number;
  unreproducible?: number;
  unverified: number;
  dual_proof_verified: number;
}

export interface StageTelemetry {
  eta_seconds: number | null;
  last_progress_at?: string | null;
  critic_funnel: StageTelemetryCriticFunnel;
  verification_breakdown: StageTelemetryVerificationBreakdown;
}

export interface FrameworkTruthConfigFact {
  key: string;
  value_masked: string;
  value_hash?: string;
  is_secret?: boolean;
  file_path?: string;
  line_start?: number;
  framework?: string;
  raw_bool?: boolean | null;
}

export interface FrameworkTruthFilterRule {
  pattern: string;
  expression?: string;
  auth_required: boolean;
  file_path?: string;
  line_start?: number;
  framework?: string;
}

export interface FrameworkTruthSqlBindingSite {
  file_path: string;
  line_start: number;
  kind: "interpolation" | "parameterized" | string;
  snippet?: string;
}

export interface FrameworkTruthSummary {
  frameworks?: string[];
  config_facts?: FrameworkTruthConfigFact[];
  filter_rules?: FrameworkTruthFilterRule[];
  anonymous_paths?: string[];
  sql_binding_sites?: FrameworkTruthSqlBindingSite[];
  feature_flags?: Record<string, Record<string, unknown>>;
  notes?: string[];
}

export interface LiveAuthzProbeRouteRecord {
  method?: string;
  path?: string;
  probed_path?: string;
  verdict: string;
  reason?: string;
  file_path?: string;
  line_start?: number;
}

export interface LiveAuthzProbeSummary {
  findings?: LiveAuthzProbeRouteRecord[];
  guarded_routes?: LiveAuthzProbeRouteRecord[];
  skipped_routes?: LiveAuthzProbeRouteRecord[];
  inconclusive_routes?: LiveAuthzProbeRouteRecord[];
  routes_probed?: number;
  mutations_allowed?: boolean;
  summary?: {
    total_routes_input?: number;
    routes_evaluated?: number;
    routes_probed?: number;
    confirmed_unauth_exposure?: number;
    confirmed_vertical_privesc?: number;
    confirmed_horizontal_idor?: number;
    confirmed_guarded?: number;
    skipped_mutation_readonly?: number;
    inconclusive?: number;
    findings_count?: number;
  };
}

export interface SecondOrderStorageEndpoint {
  storage_kind?: string;
  target_name?: string;
  file_path?: string;
  line_start?: number;
  symbol?: string;
  sink_kind?: string;
  cwe_id?: string;
}

export interface SecondOrderChainItem {
  chain_id?: string;
  storage_kind?: string;
  target_name?: string;
  write_site?: SecondOrderStorageEndpoint;
  read_sink?: SecondOrderStorageEndpoint;
  confidence?: string;
  title?: string;
  summary?: string;
}

export interface ServerOnlyStorageFactItem {
  storage_kind?: string;
  target_name?: string;
  columns?: string[];
  writer_files?: string[];
  reason?: string;
}

export interface SecondOrderBridgesSummary {
  second_order_chains?: SecondOrderChainItem[];
  server_only_storage_facts?: ServerOnlyStorageFactItem[];
  summary?: {
    writes?: number;
    external_writable_writes?: number;
    read_sinks?: number;
    second_order_chains?: number;
    server_only_storage_facts?: number;
  };
}

export interface BusinessLogicHypothesesSummary {
  anomalies?: Array<Record<string, unknown>>;
  summary?: Record<string, unknown>;
}

export interface GadgetReachabilityItem {
  gadget_id?: string;
  ecosystem?: string;
  package?: string;
  version?: string;
  classification: "gadget_chain_reachable" | "sink_without_known_gadget" | "unused_transitive_dep" | string;
  cwe_id?: string;
  sink_family?: string;
  is_transitive?: boolean;
  manifest_paths?: string[];
  sink_evidence?: string[];
  entrypoint_reachable?: boolean;
  reason?: string;
}

export interface GadgetReachabilitySummary {
  gadgets?: GadgetReachabilityItem[];
  summary?: {
    gadget_chain_reachable?: number;
    sink_without_known_gadget?: number;
    unused_transitive_dep?: number;
    ecosystems?: string[];
  };
}

export interface FullstackGapItem {
  kind?: string;
  severity?: string;
  method?: string;
  frontend_path?: string;
  backend_path?: string;
  frontend_file?: string;
  backend_file?: string;
  file_path?: string;
  line_start?: number;
  sink_type?: string;
  cwe_id?: string;
  reason?: string;
}

export interface FullstackGapsSummary {
  frontend_only_authz_gaps?: FullstackGapItem[];
  stored_dom_xss_candidates?: FullstackGapItem[];
  client_sinks?: FullstackGapItem[];
  summary?: {
    files_scanned?: number;
    api_calls?: number;
    client_guards?: number;
    dom_sinks?: number;
    frontend_only_authz_gaps?: number;
    stored_dom_xss_candidates?: number;
    client_sinks?: number;
    postmessage_origin_missing?: number;
    prototype_pollution_sink?: number;
  };
}

export interface LiveConfirmationGateSummary {
  live_confirmed_count?: number;
  high_critical_needs_review_count?: number;
  live_confirmed_chains_count?: number;
  static_hypothesis_chains_count?: number;
  headline_security_score?: number | null;
}

export interface AttackSurfaceSummary {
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

export type PatchVerificationStatus =
  | "patch_verified"
  | "patch_failed"
  | "patch_apply_error"
  | "tests_failed"
  | "still_vulnerable"
  | "skipped";

export interface PatchVerificationOutcome {
  finding_id: string;
  patch_status: PatchVerificationStatus | string;
  before_exploit_succeeded: boolean | null;
  after_exploit_blocked: boolean | null;
  tests_passed: boolean | null;
  duration_ms: number;
  summary_excerpt: string;
  language: string | null;
}

export interface FindingMetadata {
  confirmation_state?: "confirmed" | "needs_review" | "rejected_fp" | string | null;
  patch_verification?: PatchVerificationOutcome | null;
  [key: string]: unknown;
}

export interface DistillRuleRequest {
  verdict: "confirmed" | "false_positive";
  triage_reason?: string;
}

export interface DistillRuleResponse {
  rule_id: string;
  rule_kind: string;
  relative_path: string;
  verdict: "confirmed" | "false_positive" | string;
  triage_reason?: string;
  yaml_preview?: string;
  private_pack_isolated: boolean;
  gitignored_reminder?: string | null;
}

export interface SecurityMemoryItem {
  id?: string;
  verdict?: string;
  triage_reason?: string;
  file_path?: string;
  cwe_id?: string;
  [key: string]: unknown;
}

export interface SecurityMemoryResponse {
  project_id: string;
  items: SecurityMemoryItem[];
  stats: Record<string, unknown>;
}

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

export interface FindingTranslation {
  title?: string;
  description?: string;
  attack_preconditions?: string;
  critic_reasoning?: string;
  suggestion?: string;
  evidence_explanations?: string[];
  poc_steps?: string[];
}

export interface VerificationArtifact {
  kind: "static_request_template" | "sandbox_executed";
  not_executed: boolean;
  format: "curl" | "http_raw" | "script" | "steps";
  curl_command?: string | null;
  http_raw?: string | null;
  expected_observation?: string | null;
  evidence_refs?: string[];
  framework_caveat?: boolean;
  framework_caveat_reason?: string | null;
  sandbox_provenance?: {
    image?: string;
    image_digest?: string;
    exit_code?: number;
    network_mode?: string;
    commands_run?: string[];
  } | null;
}

export interface ComposedAttackChainStep {
  step: number;
  finding_id: string;
  title: string;
  primitive: string;
  severity: string;
  file_path?: string | null;
  line_start?: number | null;
  evidence_refs?: string[];
}

export interface ComposedAttackChain {
  chain_id: string;
  title: string;
  chain_confidence: "confirmed" | "supported" | "candidate";
  composite_severity: string;
  primitives: string[];
  finding_ids: string[];
  steps: ComposedAttackChainStep[];
  shared_assets: string[];
  unproven_assumptions: string[];
  narrative: string;
  verification_status?: "live_verified" | "static_hypothesis" | string | null;
  live_verified?: boolean | null;
  confidence?: number | string | null;
  live_chain_evidence?: Record<string, unknown> | Array<Record<string, unknown>> | string | null;
}

export interface AgentFinding {
  id: string;
  candidate_id?: string | null;
  task_id: string;
  vulnerability_type: string;
  issue_domain?: IssueDomain;
  domain_metrics?: Record<string, unknown> | null;
  severity: string;
  title: string;
  description: string | null;

  file_path: string | null;
  line_start: number | null;
  line_end: number | null;
  code_snippet: string | null;
  code_context?: string | null;
  grounding_status?: string | null;
  reachability?: string | null;

  status: string;
  historical_review?: HistoricalReview | null;
  needs_reconfirmation?: boolean;
  is_verified: boolean;
  has_poc: boolean;
  poc_code: string | null;
  poc_script?: string | null;

  suggestion: string | null;
  fix_code: string | null;
  ai_explanation: string | null;
  ai_confidence: number | null;
  cwe_id: string | null;
  original_severity: string | null;
  evidence_chain: EvidenceStep[] | null;
  hard_gate_passed: boolean | null;
  critic_verdict: CriticVerdict | null;
  critic_confidence: number | null;
  critic_reasoning: string | null;
  counter_evidence: Record<string, unknown>[] | null;
  attack_preconditions: string | null;
  verification_tier: VerificationTier;
  verification_status?: string | null;
  framework_caveat?: boolean;
  blind_repro?: BlindReproResult | null;
  ensemble_meta?: EnsembleFindingMeta | null;
  poc_output: string | null;
  poc_steps: string[] | null;
  verification_artifact?: VerificationArtifact | null;
  expected_observation?: string | null;
  dataflow_path?: Array<Record<string, unknown>> | null;
  slice_id: string | null;
  signal_id: string | null;
  fix_description: string | null;
  finding_metadata?: FindingMetadata | null;
  confirmation_state?: "confirmed" | "needs_review" | "rejected_fp" | string | null;
  fingerprint?: string | null;
  suppressed?: boolean;
  suppression_rule?: {
    id: string;
    project_id?: string;
    fingerprint?: string;
    status: "false_positive" | "accepted_risk" | "wont_fix" | string;
    reason?: string;
    expires_at?: string | null;
    created_by?: string | null;
    created_at?: string;
    updated_at?: string;
    finding_title?: string;
    file_path?: string;
    rule_type?: string;
    issue_domain?: IssueDomain | string;
  } | null;
  translations?: Record<string, FindingTranslation> | null;

  created_at: string;
}

export interface AgentEvent {
  id: string;
  task_id: string;
  event_type: string;
  type?: string;
  agent_id?: string | null;
  agent_role?: string | null;
  agent_name?: string;
  payload?: Record<string, unknown> | null;
  tool?: { name?: string; input?: unknown; output?: unknown; duration_ms?: number };
  token?: string;
  accumulated?: string;
  status?: string;
  phase: string | null;
  message: string | null;
  tool_name: string | null;
  tool_input?: unknown;
  tool_output?: unknown;
  tool_duration_ms: number | null;
  finding_id: string | null;
  severity?: string | null;
  verdict?: string | null;
  verification_tier?: string | null;
  verification_status?: string | null;
  tokens_used?: number;
  metadata?: Record<string, unknown> | null;
  sequence: number;
  timestamp: string;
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

export interface BlindReproduceRequest {
  mode?: "managed_stack" | "external_staging";
  staging_url?: string;
  staging_credentials?: Record<string, string>;
  role_credentials?: RoleCredentialsMap | null;
  allow_private_staging?: boolean;
  allow_dependency_cache?: boolean;
  max_steps_per_finding?: number;
  enable_enrichment_retry?: boolean;
}

export interface BlindReproduceResponse {
  task_id: string;
  finding_id: string;
  verdict: string;
  verification_tier: VerificationTier | string;
  status: string;
  is_verified: boolean;
  framework_caveat: boolean;
  blind_repro: BlindReproResult;
  finding: AgentFinding;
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

// ============ API Functions ============

/**
 * 创建 Agent 审计任务
 */
export async function createAgentTask(data: CreateAgentTaskRequest): Promise<AgentTask> {
  const response = await apiClient.post("/agent-tasks/", data);
  return response.data;
}

export interface LocalizeFindingsResponse {
  locale: string;
  translated_count: number;
  skipped_count: number;
  findings: AgentFinding[];
}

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

/**
 * 获取 Agent 任务事件列表
 */
export async function listAgentEvents(
  taskId: string,
  params?: { after_sequence?: number; before_sequence?: number; limit?: number },
  signal?: AbortSignal,
): Promise<AgentEvent[]> {
  const response = await apiClient.get<AgentEvent[]>(`/agent-tasks/${encodeURIComponent(taskId)}/events/list`, {
    params, signal,
    // The live journal holds its oldest page in place for the duration of a backward read.
    ...(params?.before_sequence && !params.after_sequence && { timeout: 30_000 }),
  });
  return response.data;
}

export async function exportAgentEvents(
  taskId: string, format: "json" | "markdown", agentId?: string,
): Promise<Blob> {
  const response = await apiClient.get<Blob>(`/agent-tasks/${encodeURIComponent(taskId)}/events/export`, {
    params: { format, agent_id: agentId },
    responseType: "blob",
  });
  return response.data;
}

export const getAgentEvents = listAgentEvents;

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

export const SSE_IDLE_TIMEOUT_MS = 45_000;

function eventStreamUrl(taskId: string, afterSequence: number) {
  return apiClient.getUri({ url: `/agent-tasks/${encodeURIComponent(taskId)}/events`, params: { after_sequence: afterSequence } });
}

/**
 * 使用 fetch 流式获取事件（支持自定义 headers）
 */
export async function* streamAgentEvents(
  taskId: string,
  afterSequence = 0,
  signal?: AbortSignal,
  onOpen?: () => void,
): AsyncGenerator<Partial<AgentEvent>, void, unknown> {
  const controller = new AbortController();
  let idleTimer: ReturnType<typeof setTimeout> | undefined;
  const resetIdleTimer = () => {
    clearTimeout(idleTimer);
    idleTimer = setTimeout(() => {
      controller.abort(new DOMException(i18n.t("common:requestTimeout"), "TimeoutError"));
    }, SSE_IDLE_TIMEOUT_MS);
  };
  const abort = () => controller.abort(signal?.reason);
  if (signal?.aborted) abort();
  signal?.addEventListener("abort", abort, { once: true });
  resetIdleTimer();
  try {
    const token = getAccessToken();
    const response = await fetch(eventStreamUrl(taskId, afterSequence), {
      headers: {
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        Accept: "text/event-stream",
      },
      signal: controller.signal,
    });
    if (response.status === 401) {
      handleAuthExpired(token);
      throw new SessionExpiredError(i18n.t("common:yourSessionIsMissingOrHasExpiredSignIn"));
    }
    if (!response.ok) throw new Error(i18n.t("agent:eventStreamError", { status: response.statusText }));
    if (!response.body) throw new Error(i18n.t("common:uiNoResponseBody"));

    const reader = response.body.pipeThrough(new TextDecoderStream(), { signal: controller.signal })
      .pipeThrough(new EventSourceParserStream({ onComment: resetIdleTimer })).getReader();
    try {
      resetIdleTimer();
      onOpen?.();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        resetIdleTimer();
        try {
          const frame = JSON.parse(value.data);
          if (frame && typeof frame === "object" && !Array.isArray(frame)) {
            yield { ...frame, event_type: frame.event_type || frame.type || value.event, id: frame.id || value.id };
          }
        } catch {
          // Non-JSON keepalives from older deployments.
        }
      }
    } finally {
      await reader.cancel().catch(() => undefined);
      reader.releaseLock();
    }
  } finally {
    clearTimeout(idleTimer);
    signal?.removeEventListener("abort", abort);
    controller.abort();
  }
}

// ============ Agent Tree Types ============

export interface AgentTreeNode {
  id: string;
  agent_id: string;
  agent_name: string;
  agent_type: string;
  role?: string | null;
  slice_id?: string | null;
  parent_agent_id: string | null;
  depth: number;
  task_description: string | null;
  knowledge_modules: string[] | null;
  status:
    | "created"
    | "running"
    | "completed"
    | "failed"
    | "waiting"
    | "superseded"
    | "max_iterations"
    | "timed_out"
    | "budget_exhausted";
  result_summary: string | null;
  findings_count: number;
  iterations: number;
  tokens_used: number;
  tool_calls: number;
  duration_ms: number | null;
  children: AgentTreeNode[];
}

export interface AgentTreeResponse {
  task_id: string;
  root_agent_id: string | null;
  total_agents: number;
  running_agents: number;
  completed_agents: number;
  failed_agents: number;
  total_findings: number;
  nodes: AgentTreeNode[];
}

export interface AgentCheckpoint {
  id: string;
  agent_id: string;
  agent_name: string;
  agent_type: string;
  iteration: number;
  status: string;
  total_tokens: number;
  tool_calls: number;
  findings_count: number;
  checkpoint_type: "auto" | "manual" | "error" | "final";
  checkpoint_name: string | null;
  created_at: string | null;
}

export interface CheckpointDetail extends AgentCheckpoint {
  task_id: string;
  parent_agent_id: string | null;
  state_data: Record<string, unknown>;
  metadata: Record<string, unknown> | null;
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
    responseType: 'blob',
  });

  // Calculate filename
  let filename = `audit-report-${taskId.slice(0, 8)}.md`;
  if (format === 'json') {
    filename = `audit-report-${taskId.slice(0, 8)}.json`;
  }

  // Try to get filename from header
  const contentDisposition = response.headers['content-disposition'];
  if (contentDisposition) {
    const match = contentDisposition.match(/filename=(.+)/);
    if (match && match[1]) filename = match[1].replace(/['"]/g, ''); // Remove quotes if present
  }

  downloadBlob(new Blob([response.data]), filename);
}

