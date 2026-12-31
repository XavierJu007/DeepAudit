export interface ScanBreakdownEntryDir {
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

export interface ScanBreakdownLike {
  files_scanned?: number;
  entrypoints_total?: number;
  entrypoint_dir_count?: number;
  entrypoint_dirs?: ScanBreakdownEntryDir[];
  dangerous_ops_total?: number;
  dangerous_op_categories?: number;
  dangerous_ops?: ScanBreakdownDangerousOp[];
  signal_rules?: ScanBreakdownSignalRule[];
}

export interface ReconOfflineHitLike {
  pattern_id?: string;
  title?: string;
  title_zh?: string;
  category?: string;
  file_path?: string;
}

export type ReachabilityStatus = "reachable" | "imported_only" | "unreachable";

export interface DependencyCveLike {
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
  reachability?: string;
  reachability_evidence?: string[];
  reachability_reason?: string;
}

export interface BusinessLogicAnomalyLike {
  anomaly_id?: string;
  kind?: string;
  severity?: string;
  method?: string;
  path?: string;
  file_path?: string;
  line?: number;
  peer_protected_ratio?: number | null;
  evidence?: string;
  cwe_id?: string;
}

export interface PoisoningAlertLike {
  kind?: string;
  file_path?: string;
  line?: number;
  severity?: string;
  excerpt?: string;
}

export interface ReconSummaryLike {
  files_indexed?: number;
  entrypoints_count?: number;
  routes_count?: number;
  offline_hits_count?: number;
  candidate_paths_count?: number;
  reachable_cves_count?: number;
  imported_only_cves_count?: number;
  unreachable_cves_count?: number;
  business_logic_anomalies_count?: number;
  poisoning_alerts_count?: number;
}

export interface ReconModelLike {
  languages?: string[];
  frameworks?: string[];
  summary?: ReconSummaryLike;
  offline_hits?: ReconOfflineHitLike[];
  route_anomalies?: Array<{ file_path?: string }>;
  candidate_paths?: Array<{ file_path?: string; sink_file?: string; pattern_id?: string }>;
  dependency_cves?: DependencyCveLike[];
  business_logic_anomalies?: BusinessLogicAnomalyLike[];
  poisoning_alerts?: PoisoningAlertLike[];
}

export function asObjectRecord(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

export function asScanBreakdown(value: unknown): ScanBreakdownLike | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as ScanBreakdownLike;
}

export function asReconModel(value: unknown): ReconModelLike | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as ReconModelLike;
}

export function asDependencyCves(value: unknown): DependencyCveLike[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (item): item is DependencyCveLike =>
      Boolean(item) && typeof item === "object" && !Array.isArray(item),
  );
}

export function asBusinessLogicAnomalies(value: unknown): BusinessLogicAnomalyLike[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (item): item is BusinessLogicAnomalyLike =>
      Boolean(item) && typeof item === "object" && !Array.isArray(item),
  );
}

export function asPoisoningAlerts(value: unknown): PoisoningAlertLike[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (item): item is PoisoningAlertLike =>
      Boolean(item) && typeof item === "object" && !Array.isArray(item),
  );
}

export function normalizeReachability(value: unknown): ReachabilityStatus | null {
  if (typeof value !== "string") return null;
  const norm = value.trim().toLowerCase();
  if (norm === "reachable" || norm === "imported_only" || norm === "unreachable") {
    return norm;
  }
  return null;
}

export function readSummaryCount(
  key: keyof ReconSummaryLike,
  ...sources: Array<Record<string, unknown> | ReconSummaryLike | null | undefined>
): number | null {
  for (const src of sources) {
    if (!src || typeof src !== "object") continue;
    const raw = (src as Record<string, unknown>)[key];
    if (typeof raw === "number" && Number.isFinite(raw) && raw >= 0) {
      return Math.floor(raw);
    }
  }
  return null;
}

export const REACHABILITY_RANK: Record<ReachabilityStatus, number> = {
  reachable: 0,
  imported_only: 1,
  unreachable: 2,
};

export const SEVERITY_RANK: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

export const SEVERITY_DOT_CLASS: Record<string, string> = {
  critical: "bg-severity-critical",
  high: "bg-severity-high",
  medium: "bg-severity-medium",
  low: "bg-severity-low",
  info: "bg-severity-info",
};

export const SEVERITY_TEXT_CLASS: Record<string, string> = {
  critical: "text-severity-critical",
  high: "text-severity-high",
  medium: "text-severity-medium",
  low: "text-severity-low",
  info: "text-severity-info",
};

export function looksLikeSourceFilePath(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || /\s/.test(trimmed)) return false;
  if (trimmed.startsWith("/") || /^https?:\/\//i.test(trimmed)) return false;
  return trimmed.includes("/") || /\.[A-Za-z0-9]{1,8}$/.test(trimmed);
}

export function dirOfPath(rawPath: string): string {
  const cleaned = rawPath.replace(/\\/g, "/").replace(/^\/+/, "").trim();
  if (!cleaned) return ".";
  const parts = cleaned.split("/").filter(Boolean);
  if (parts.length <= 1) return ".";
  return parts.slice(0, -1).join("/");
}

export const DEFAULT_RULE_ROWS = 10;
export const DEFAULT_BAR_ROWS = 6;
export const DEFAULT_SCA_ROWS = 6;
export const DEFAULT_BIZLOGIC_ROWS = 6;
export const DEFAULT_POISONING_ROWS = 5;
