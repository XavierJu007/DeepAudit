/**
 * Agent Finding, verification artifact, patch verification, rule distillation, and localization types.
 */

import type { HistoricalReview } from "../researchWorkbench";
import type {
  BlindReproResult,
  CriticVerdict,
  EnsembleFindingMeta,
  EvidenceStep,
  IssueDomain,
  RoleCredentialsMap,
  VerificationTier,
} from "./coreTypes";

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

export interface LocalizeFindingsResponse {
  locale: string;
  translated_count: number;
  skipped_count: number;
  findings: AgentFinding[];
}
