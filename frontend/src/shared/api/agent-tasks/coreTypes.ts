/**
 * Core Agent Tasks types, enums, and entity interfaces.
 */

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
