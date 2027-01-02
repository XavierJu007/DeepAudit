import type { ComposedAttackChain } from "@/shared/api/agentTasks";
import type { CallChainItem } from "../AttackPathGraph";

export interface ReconSummary {
  files_indexed?: number;
  entrypoints_count?: number;
  routes_count?: number;
  authz_anomalies_count?: number;
  offline_hits_count?: number;
  cve_hits_count?: number;
  defenses_count?: number;
  candidate_paths_count?: number;
}

export interface ReconRouteAnomaly {
  method?: string;
  path?: string;
  file_path?: string;
  line?: number;
  guard_status?: string;
  anomaly_reason?: string;
}

export interface ReconOfflineHit {
  pattern_id?: string;
  title?: string;
  title_zh?: string;
  cwe_id?: string;
  severity?: string;
  category?: string;
  file_path?: string;
  line?: number;
  snippet?: string;
  remediation?: string;
}

export interface ReconDependencyCve {
  id?: string;
  ecosystem?: string;
  package?: string;
  installed_version?: string;
  fixed_version?: string;
  severity?: string;
  cvss?: number | null;
  cwe_ids?: string[];
  manifest_path?: string;
  summary?: string;
  remediation?: string;
}

export interface ReconDefense {
  category?: string;
  name?: string;
  file_path?: string;
  line?: number;
  scope?: string;
}

export interface ReconCandidatePath {
  entrypoint?: string;
  file_path?: string;
  sink_file?: string;
  sink_line?: number;
  pattern_id?: string;
  cwe_id?: string;
  hops?: string[];
}

export interface ReconModel {
  generated_at?: string;
  languages?: string[];
  frameworks?: string[];
  summary?: ReconSummary;
  route_anomalies?: ReconRouteAnomaly[];
  offline_hits?: ReconOfflineHit[];
  dependency_cves?: ReconDependencyCve[];
  defenses?: ReconDefense[];
  candidate_paths?: ReconCandidatePath[];
}

export interface CoverageLedger {
  total_registered?: number;
  first_party_analyzed?: number;
  first_party_pending?: number;
  deferred_by_budget?: number;
  skipped_generated?: number;
  skipped_vendor?: number;
  skipped_test?: number;
  skipped_asset?: number;
  deferred_samples?: string[];
  skipped_samples?: Record<string, string[]>;
  reasons?: Record<string, string>;
}

export function asReconModel(value: unknown): ReconModel | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as ReconModel;
}

export function asCoverageLedger(value: unknown): CoverageLedger | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as CoverageLedger;
}

export function asCallChains(value: unknown): CallChainItem[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is CallChainItem => !!item && typeof item === "object" && !Array.isArray(item));
}

export function asComposedAttackChains(value: unknown): ComposedAttackChain[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (item): item is ComposedAttackChain =>
      !!item && typeof item === "object" && !Array.isArray(item) && typeof (item as ComposedAttackChain).title === "string",
  );
}

export function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  return value as Record<string, unknown>;
}
