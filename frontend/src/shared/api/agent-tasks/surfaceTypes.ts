/**
 * Attack surface, project security map, telemetry, and composed attack chain types.
 */

import type { EnsembleSummary } from "./coreTypes";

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
