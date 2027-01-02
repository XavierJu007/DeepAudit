import type { TFunction } from "i18next";
import type {
  AgentTask,
  AuditSastSignal,
  AuditSlice,
  FrameworkTruthSummary,
  FullstackGapsSummary,
  GadgetReachabilitySummary,
  LiveAuthzProbeSummary,
  LiveConfirmationGateSummary,
  SecondOrderBridgesSummary,
} from "@/shared/api/agentTasks";
import type { ProjectCodeStats, ProjectCodeStatsLanguage } from "@/shared/api/projects";
import { formatTitle } from "../../utils";
import {
  asBusinessLogicAnomalies,
  asDependencyCves,
  asObjectRecord,
  asPoisoningAlerts,
  type BusinessLogicAnomalyLike,
  type DependencyCveLike,
  dirOfPath,
  looksLikeSourceFilePath,
  normalizeReachability,
  type PoisoningAlertLike,
  REACHABILITY_RANK,
  type ReconModelLike,
  type ReconOfflineHitLike,
  type ReconSummaryLike,
  readSummaryCount,
  type ScanBreakdownDangerousOp,
  type ScanBreakdownEntryDir,
  type ScanBreakdownSignalRule,
  SEVERITY_RANK,
} from "./helpers";

export interface ScaSummaryMetrics {
  reachable: number;
  importedOnly: number;
  unreachable: number;
  total: number;
}

export interface QualityPerfBaselineSummary {
  nPlusOneCount: number;
  blockingAsyncCount: number;
  sqlOrmCount: number;
  redosCount: number;
  quadraticCount: number;
  performanceTotal: number;
  performanceHotspotFiles: number;
  cloneClusterCount: number;
  circularDependencyCount: number;
  architectureSmellCount: number;
  maxCyclomaticComplexity: number;
  maxCognitiveComplexity: number;
  qualityTotal: number;
  qualityHotspotFiles: number;
  hasPerformanceData: boolean;
  hasQualityData: boolean;
}

const SQL_ORM_CATEGORY_KEYS = new Set([
  "sql_orm",
  "sql_performance",
  "sql_antipattern",
  "unbounded_query",
]);

const ARCHITECTURE_SMELL_CATEGORY_KEYS = new Set([
  "architecture_smell",
  "architecture",
  "layer_inversion",
  "god_module",
  "missing_timeout",
  "silent_exception",
]);

function readNonNegativeInt(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value >= 0
    ? Math.floor(value)
    : null;
}

function readCategorySum(
  byCategory: Record<string, unknown> | null,
  keys: ReadonlySet<string>,
): number {
  if (!byCategory) return 0;
  let total = 0;
  for (const [key, value] of Object.entries(byCategory)) {
    if (!keys.has(key.trim().toLowerCase())) continue;
    total += readNonNegativeInt(value) ?? 0;
  }
  return total;
}

function readHotspotMeta(
  attackSurfaceSummary: AgentTask["attack_surface_summary"],
  repoStats: AgentTask["repo_stats"],
  key: "quality_hotspots" | "performance_hotspots",
) {
  const repoRecon = asObjectRecord(repoStats?.recon_model);
  const summaryRecon = asObjectRecord(attackSurfaceSummary?.recon_model);
  const raw =
    asObjectRecord(repoStats?.[key]) ??
    asObjectRecord(repoRecon?.[key]) ??
    asObjectRecord(attackSurfaceSummary?.[key]) ??
    asObjectRecord(summaryRecon?.[key]);
  const summary = asObjectRecord(raw?.metrics_summary);
  const files = Object.values(asObjectRecord(raw?.hotspots) ?? {}).filter(
    (score) => readNonNegativeInt(score) !== null,
  ).length;
  return { summary, categories: asObjectRecord(summary?.by_category), files };
}

export function deriveQualityPerfBaseline(
  attackSurfaceSummary: AgentTask["attack_surface_summary"],
  repoStats: AgentTask["repo_stats"],
  auditDomain?: string | null,
): QualityPerfBaselineSummary | null {
  if (auditDomain?.trim().toLowerCase() === "security") return null;
  const perf = readHotspotMeta(attackSurfaceSummary, repoStats, "performance_hotspots");
  const qual = readHotspotMeta(attackSurfaceSummary, repoStats, "quality_hotspots");

  const nPlusOneCount = readNonNegativeInt(perf.summary?.n_plus_one_count) ?? 0;
  const blockingAsyncCount = readNonNegativeInt(perf.summary?.blocking_async_count) ?? 0;
  const sqlOrmCount =
    readNonNegativeInt(perf.summary?.sql_orm_count) ??
    readCategorySum(perf.categories, SQL_ORM_CATEGORY_KEYS);
  const redosCount = readNonNegativeInt(perf.summary?.redos_count) ?? 0;
  const quadraticCount = readNonNegativeInt(perf.summary?.quadratic_count) ?? 0;
  const performanceTotal = readNonNegativeInt(perf.summary?.total_findings) ?? 0;

  const cloneClusterCount = readNonNegativeInt(qual.summary?.clone_cluster_count) ?? 0;
  const circularDependencyCount =
    readNonNegativeInt(qual.summary?.circular_dependency_count) ?? 0;
  const architectureSmellCount =
    readNonNegativeInt(qual.summary?.architecture_smell_count) ??
    readCategorySum(qual.categories, ARCHITECTURE_SMELL_CATEGORY_KEYS);
  const maxCyclomaticComplexity =
    readNonNegativeInt(qual.summary?.max_cyclomatic_complexity) ?? 0;
  const maxCognitiveComplexity =
    readNonNegativeInt(qual.summary?.max_cognitive_complexity) ?? 0;
  const qualityTotal = readNonNegativeInt(qual.summary?.total_findings) ?? 0;

  const hasPerformanceData = [
    nPlusOneCount,
    blockingAsyncCount,
    sqlOrmCount,
    redosCount,
    quadraticCount,
    performanceTotal,
    perf.files,
  ].some((n) => n > 0);

  const hasQualityData = [
    cloneClusterCount,
    circularDependencyCount,
    architectureSmellCount,
    maxCyclomaticComplexity,
    maxCognitiveComplexity,
    qualityTotal,
    qual.files,
  ].some((n) => n > 0);

  if (!hasPerformanceData && !hasQualityData) return null;

  return {
    nPlusOneCount,
    blockingAsyncCount,
    sqlOrmCount,
    redosCount,
    quadraticCount,
    performanceTotal,
    performanceHotspotFiles: perf.files,
    cloneClusterCount,
    circularDependencyCount,
    architectureSmellCount,
    maxCyclomaticComplexity,
    maxCognitiveComplexity,
    qualityTotal,
    qualityHotspotFiles: qual.files,
    hasPerformanceData,
    hasQualityData,
  };
}

function readBaselinePanelRecord(
  attackSurfaceSummary: AgentTask["attack_surface_summary"],
  repoStats: AgentTask["repo_stats"],
  key: string,
): Record<string, unknown> | null {
  return asObjectRecord(attackSurfaceSummary?.[key]) ?? asObjectRecord(repoStats?.[key]);
}

export function deriveCodeStats(
  attackSurfaceSummary: AgentTask["attack_surface_summary"],
): ProjectCodeStats | null {
  const raw = asObjectRecord(attackSurfaceSummary?.code_stats);
  if (!raw || raw.available !== true) return null;
  return raw as unknown as ProjectCodeStats;
}

export function deriveTopCodeLanguages(
  codeStats: ProjectCodeStats | null,
): ProjectCodeStatsLanguage[] {
  if (!codeStats || !Array.isArray(codeStats.by_language)) return [];
  return [...codeStats.by_language]
    .filter(
      (item) =>
        item &&
        typeof item.language === "string" &&
        typeof item.lines === "number" &&
        typeof item.percentage === "number",
    )
    .sort((a, b) => b.lines - a.lines)
    .slice(0, 4);
}

export function deriveFirstSignalIdByRule(
  signals: AuditSastSignal[] | null,
): Map<string, string> {
  const map = new Map<string, string>();
  for (const sig of signals ?? []) {
    if (sig.rule_id && !map.has(sig.rule_id)) {
      map.set(sig.rule_id, sig.id);
    }
  }
  return map;
}

export function deriveFilesScanned(
  breakdownFilesScanned: number | undefined,
  reconFilesIndexed: number | undefined,
  indexedFiles: number | undefined,
  totalFiles: number | undefined,
): number {
  if (typeof breakdownFilesScanned === "number") return breakdownFilesScanned;
  if (typeof reconFilesIndexed === "number") return reconFilesIndexed;
  return indexedFiles || totalFiles || 0;
}

export function deriveEntrypointDirs(
  breakdownDirs: ScanBreakdownEntryDir[] | undefined,
  attackSurfaceSummary: AgentTask["attack_surface_summary"],
  slices: AuditSlice[] | null,
  routeAnomalies: ReconModelLike["route_anomalies"],
): ScanBreakdownEntryDir[] {
  if (Array.isArray(breakdownDirs) && breakdownDirs.length > 0) {
    return breakdownDirs
      .filter(
        (item): item is ScanBreakdownEntryDir =>
          typeof item?.dir === "string" && typeof item?.count === "number",
      )
      .sort((a, b) => b.count - a.count);
  }
  const counts = new Map<string, number>();
  const bump = (path: unknown) => {
    if (typeof path !== "string" || !path.trim()) return;
    const dir = dirOfPath(path);
    counts.set(dir, (counts.get(dir) ?? 0) + 1);
  };
  const extracted = attackSurfaceSummary?.entrypoints ?? attackSurfaceSummary?.entry_points;
  if (Array.isArray(extracted)) {
    for (const entry of extracted) {
      if (typeof entry === "string" && looksLikeSourceFilePath(entry)) {
        bump(entry);
      } else if (entry && typeof entry === "object") {
        const rec = entry as Record<string, unknown>;
        const candidate =
          typeof rec.file_path === "string" && looksLikeSourceFilePath(rec.file_path)
            ? rec.file_path
            : typeof rec.path === "string" && looksLikeSourceFilePath(rec.path)
              ? rec.path
              : null;
        if (candidate) bump(candidate);
      }
    }
  }
  if (counts.size === 0 && Array.isArray(slices)) {
    const seenFiles = new Set<string>();
    const entrySlices = slices.filter((slice) => (slice.entry_points?.length ?? 0) > 0);
    const sourceSlices = entrySlices.length > 0 ? entrySlices : slices;
    for (const slice of sourceSlices) {
      for (const file of slice.target_files ?? []) {
        if (file && looksLikeSourceFilePath(file) && !seenFiles.has(file)) {
          seenFiles.add(file);
          bump(file);
        }
      }
    }
    if (counts.size === 0) {
      for (const slice of slices) {
        for (const ep of slice.entry_points ?? []) {
          if (ep && looksLikeSourceFilePath(ep) && !seenFiles.has(ep)) {
            seenFiles.add(ep);
            bump(ep);
          }
        }
      }
    }
  }
  if (counts.size === 0 && Array.isArray(routeAnomalies)) {
    for (const item of routeAnomalies) bump(item.file_path);
  }
  return Array.from(counts.entries())
    .map(([dir, count]) => ({ dir, count }))
    .sort((a, b) => b.count - a.count);
}

export function deriveDangerousOps(
  breakdownOps: ScanBreakdownDangerousOp[] | undefined,
  offlineHits: ReconOfflineHitLike[] | undefined,
  signals: AuditSastSignal[] | null,
  isZh: boolean,
): ScanBreakdownDangerousOp[] {
  if (Array.isArray(breakdownOps) && breakdownOps.length > 0) {
    return breakdownOps
      .filter(
        (item): item is ScanBreakdownDangerousOp =>
          typeof item?.name === "string" && typeof item?.count === "number",
      )
      .sort((a, b) => b.count - a.count);
  }
  const map = new Map<string, ScanBreakdownDangerousOp>();
  for (const hit of offlineHits ?? []) {
    const name = (isZh && hit.title_zh ? hit.title_zh : hit.title) || hit.pattern_id || "sink";
    const category = hit.category || "sink";
    const key = `${category}::${name}`;
    const existing = map.get(key);
    if (existing) existing.count += 1;
    else map.set(key, { name, category, count: 1 });
  }
  if (map.size === 0 && Array.isArray(signals)) {
    for (const sig of signals) {
      const name = sig.rule_id || sig.tool_name || "signal";
      const category = sig.cwe_id || sig.tool_name || "sast";
      const key = `${category}::${name}`;
      const existing = map.get(key);
      if (existing) existing.count += 1;
      else map.set(key, { name, category, count: 1 });
    }
  }
  return Array.from(map.values()).sort((a, b) => b.count - a.count);
}

export function deriveSignalRules(
  breakdownRules: ScanBreakdownSignalRule[] | undefined,
  signals: AuditSastSignal[] | null,
  offlineHits: ReconOfflineHitLike[] | undefined,
  isZh: boolean,
): ScanBreakdownSignalRule[] {
  if (Array.isArray(breakdownRules) && breakdownRules.length > 0) {
    return breakdownRules
      .filter((item): item is ScanBreakdownSignalRule => typeof item?.rule_id === "string")
      .sort((a, b) => b.hits - a.hits);
  }
  if (Array.isArray(signals) && signals.length > 0) {
    const grouped = new Map<
      string,
      { rule_id: string; label: string; files: Set<string>; hits: number; triaged: number }
    >();
    for (const sig of signals) {
      const ruleId = sig.rule_id || sig.tool_name || "unknown";
      let entry = grouped.get(ruleId);
      if (!entry) {
        entry = {
          rule_id: ruleId,
          label: formatTitle(sig.message || sig.tool_name || ""),
          files: new Set<string>(),
          hits: 0,
          triaged: 0,
        };
        grouped.set(ruleId, entry);
      }
      if (sig.file_path) entry.files.add(sig.file_path);
      entry.hits += 1;
      if (sig.triage_status && sig.triage_status !== "pending") {
        entry.triaged += 1;
      }
    }
    return Array.from(grouped.values())
      .map((entry) => ({
        rule_id: entry.rule_id,
        label: entry.label,
        files_count: entry.files.size,
        hits: entry.hits,
        triaged: entry.triaged,
      }))
      .sort((a, b) => b.hits - a.hits);
  }
  // Minimal historical fallback from recon offline_hits when signals array is empty
  const offline = offlineHits ?? [];
  if (offline.length > 0) {
    const grouped = new Map<
      string,
      { rule_id: string; label: string; files: Set<string>; hits: number }
    >();
    for (const hit of offline) {
      const ruleId = hit.pattern_id || hit.title || "offline-rule";
      let entry = grouped.get(ruleId);
      if (!entry) {
        entry = {
          rule_id: ruleId,
          label: (isZh && hit.title_zh ? hit.title_zh : hit.title) || "",
          files: new Set<string>(),
          hits: 0,
        };
        grouped.set(ruleId, entry);
      }
      if (hit.file_path) entry.files.add(hit.file_path);
      entry.hits += 1;
    }
    return Array.from(grouped.values())
      .map((entry) => ({
        rule_id: entry.rule_id,
        label: entry.label,
        files_count: entry.files.size,
        hits: entry.hits,
        triaged: 0,
      }))
      .sort((a, b) => b.hits - a.hits);
  }
  return [];
}

export function deriveDependencyCves(
  repoStats: AgentTask["repo_stats"],
  reconDependencyCves: DependencyCveLike[] | undefined,
): DependencyCveLike[] {
  const topLevel = asDependencyCves(repoStats?.dependency_cves);
  const nested = asDependencyCves(reconDependencyCves);
  const source = topLevel.length > 0 ? topLevel : nested;
  return [...source].sort((a, b) => {
    const ra = normalizeReachability(a.reachability);
    const rb = normalizeReachability(b.reachability);
    const rDiff = (ra ? REACHABILITY_RANK[ra] : 3) - (rb ? REACHABILITY_RANK[rb] : 3);
    if (rDiff !== 0) return rDiff;
    const sa = SEVERITY_RANK[(a.severity || "info").toLowerCase()] ?? 4;
    const sb = SEVERITY_RANK[(b.severity || "info").toLowerCase()] ?? 4;
    if (sa !== sb) return sa - sb;
    return (a.id || "").localeCompare(b.id || "");
  });
}

export function deriveScaSummary(
  dependencyCves: DependencyCveLike[],
  reconSummary: ReconSummaryLike | undefined,
  repoStats: AgentTask["repo_stats"],
): ScaSummaryMetrics {
  const topSummary = asObjectRecord(repoStats?.summary);
  let arrReachable = 0;
  let arrImported = 0;
  let arrUnreachable = 0;
  for (const cve of dependencyCves) {
    const status = normalizeReachability(cve.reachability);
    if (status === "reachable") arrReachable += 1;
    else if (status === "imported_only") arrImported += 1;
    else if (status === "unreachable") arrUnreachable += 1;
  }
  const reachable =
    readSummaryCount("reachable_cves_count", reconSummary, topSummary, repoStats) ?? arrReachable;
  const importedOnly =
    readSummaryCount("imported_only_cves_count", reconSummary, topSummary, repoStats) ??
    arrImported;
  const unreachable =
    readSummaryCount("unreachable_cves_count", reconSummary, topSummary, repoStats) ??
    arrUnreachable;
  const total = Math.max(dependencyCves.length, reachable + importedOnly + unreachable);
  return { reachable, importedOnly, unreachable, total };
}

export function deriveBusinessLogicAnomalies(
  repoStats: AgentTask["repo_stats"],
  attackSurfaceSummary: AgentTask["attack_surface_summary"],
  reconAnomalies: BusinessLogicAnomalyLike[] | undefined,
): BusinessLogicAnomalyLike[] {
  const topLevel = asBusinessLogicAnomalies(repoStats?.business_logic_anomalies);
  const nested = asBusinessLogicAnomalies(reconAnomalies);
  const v14Hyp =
    asObjectRecord(attackSurfaceSummary?.business_logic_hypotheses) ??
    asObjectRecord(repoStats?.business_logic_hypotheses);
  const fromV14 = asBusinessLogicAnomalies(v14Hyp?.anomalies);
  const source = topLevel.length > 0 ? topLevel : nested.length > 0 ? nested : fromV14;
  return [...source].sort((a, b) => {
    const sa = SEVERITY_RANK[(a.severity || "medium").toLowerCase()] ?? 4;
    const sb = SEVERITY_RANK[(b.severity || "medium").toLowerCase()] ?? 4;
    if (sa !== sb) return sa - sb;
    return (a.file_path || "").localeCompare(b.file_path || "") || (a.line ?? 0) - (b.line ?? 0);
  });
}

export function deriveBusinessLogicTotal(
  anomaliesCount: number,
  reconSummary: ReconSummaryLike | undefined,
  repoStats: AgentTask["repo_stats"],
): number {
  const topSummary = asObjectRecord(repoStats?.summary);
  const fromSummary = readSummaryCount(
    "business_logic_anomalies_count",
    reconSummary,
    topSummary,
    repoStats,
  );
  return Math.max(anomaliesCount, fromSummary ?? 0);
}

export function derivePoisoningAlerts(
  reconPoisoningAlerts: PoisoningAlertLike[] | undefined,
  repoStats: AgentTask["repo_stats"],
): PoisoningAlertLike[] {
  const nested = asPoisoningAlerts(reconPoisoningAlerts);
  const topLevel = asPoisoningAlerts(repoStats?.poisoning_alerts);
  const source = nested.length > 0 ? nested : topLevel;
  return [...source].sort((a, b) => {
    const sa = SEVERITY_RANK[(a.severity || "medium").toLowerCase()] ?? 4;
    const sb = SEVERITY_RANK[(b.severity || "medium").toLowerCase()] ?? 4;
    if (sa !== sb) return sa - sb;
    return (
      (a.file_path || "").localeCompare(b.file_path || "") ||
      (a.line ?? 0) - (b.line ?? 0) ||
      (a.kind || "").localeCompare(b.kind || "")
    );
  });
}

export function deriveLiveConfirmationGate(
  attackSurfaceSummary: AgentTask["attack_surface_summary"],
  repoStats: AgentTask["repo_stats"],
): LiveConfirmationGateSummary | null {
  const raw = readBaselinePanelRecord(attackSurfaceSummary, repoStats, "live_confirmation_gate");
  if (!raw) return null;
  const hasCount = [
    raw.live_confirmed_count,
    raw.high_critical_needs_review_count,
    raw.live_confirmed_chains_count,
    raw.static_hypothesis_chains_count,
  ].some((v) => typeof v === "number" && Number.isFinite(v));
  return hasCount ? (raw as LiveConfirmationGateSummary) : null;
}

export function deriveFrameworkTruth(
  attackSurfaceSummary: AgentTask["attack_surface_summary"],
  repoStats: AgentTask["repo_stats"],
): FrameworkTruthSummary | null {
  const raw = readBaselinePanelRecord(attackSurfaceSummary, repoStats, "framework_truth");
  if (!raw) return null;
  const facts = Array.isArray(raw.config_facts) ? raw.config_facts : [];
  const rules = Array.isArray(raw.filter_rules) ? raw.filter_rules : [];
  const bindings = Array.isArray(raw.sql_binding_sites) ? raw.sql_binding_sites : [];
  const anon = Array.isArray(raw.anonymous_paths) ? raw.anonymous_paths : [];
  const fws = Array.isArray(raw.frameworks) ? raw.frameworks : [];
  if (facts.length + rules.length + bindings.length + anon.length + fws.length === 0) return null;
  return raw as FrameworkTruthSummary;
}

export function deriveLiveAuthzProbe(
  attackSurfaceSummary: AgentTask["attack_surface_summary"],
  repoStats: AgentTask["repo_stats"],
): LiveAuthzProbeSummary | null {
  const raw = readBaselinePanelRecord(attackSurfaceSummary, repoStats, "live_authz_probe");
  if (!raw) return null;
  const findingsList = Array.isArray(raw.findings) ? raw.findings : [];
  const guardedList = Array.isArray(raw.guarded_routes) ? raw.guarded_routes : [];
  const probed = typeof raw.routes_probed === "number" ? raw.routes_probed : 0;
  const hasSummary = Boolean(asObjectRecord(raw.summary));
  if (findingsList.length === 0 && guardedList.length === 0 && probed === 0 && !hasSummary) {
    return null;
  }
  return raw as LiveAuthzProbeSummary;
}

export function deriveSecondOrderBridges(
  attackSurfaceSummary: AgentTask["attack_surface_summary"],
  repoStats: AgentTask["repo_stats"],
): SecondOrderBridgesSummary | null {
  const raw = readBaselinePanelRecord(attackSurfaceSummary, repoStats, "second_order_bridges");
  if (!raw) return null;
  const chains = Array.isArray(raw.second_order_chains) ? raw.second_order_chains : [];
  const facts = Array.isArray(raw.server_only_storage_facts) ? raw.server_only_storage_facts : [];
  if (chains.length === 0 && facts.length === 0) return null;
  return raw as SecondOrderBridgesSummary;
}

export function deriveGadgetReachability(
  attackSurfaceSummary: AgentTask["attack_surface_summary"],
  repoStats: AgentTask["repo_stats"],
): GadgetReachabilitySummary | null {
  const raw = readBaselinePanelRecord(attackSurfaceSummary, repoStats, "gadget_reachability");
  if (!raw) return null;
  const gadgets = Array.isArray(raw.gadgets) ? raw.gadgets : [];
  if (gadgets.length === 0) return null;
  return raw as GadgetReachabilitySummary;
}

export function deriveFullstackGaps(
  attackSurfaceSummary: AgentTask["attack_surface_summary"],
  repoStats: AgentTask["repo_stats"],
): FullstackGapsSummary | null {
  const raw = readBaselinePanelRecord(attackSurfaceSummary, repoStats, "fullstack_gaps");
  if (!raw) return null;
  const authz = Array.isArray(raw.frontend_only_authz_gaps) ? raw.frontend_only_authz_gaps : [];
  const xss = Array.isArray(raw.stored_dom_xss_candidates) ? raw.stored_dom_xss_candidates : [];
  const sinks = Array.isArray(raw.client_sinks) ? raw.client_sinks : [];
  if (authz.length === 0 && xss.length === 0 && sinks.length === 0) return null;
  return raw as FullstackGapsSummary;
}

export function countTruthSqlInterpolated(
  frameworkTruth: FrameworkTruthSummary | null,
): number {
  const sites = Array.isArray(frameworkTruth?.sql_binding_sites)
    ? frameworkTruth.sql_binding_sites
    : [];
  return sites.filter(
    (s) => (s.kind || "").toLowerCase().includes("interp") || (s.snippet || "").includes("${"),
  ).length;
}

export function getAuthzVerdictLabel(
  translate: TFunction,
  verdict: string,
): { label: string; tone: string; dot: string } {
  switch (verdict) {
    case "confirmed_unauth_exposure":
      return {
        label: translate("agent:v14AuthzUnauthExposure"),
        tone: "text-severity-critical",
        dot: "bg-severity-critical",
      };
    case "confirmed_vertical_privesc":
      return {
        label: translate("agent:v14AuthzVerticalPrivesc"),
        tone: "text-severity-critical",
        dot: "bg-severity-critical",
      };
    case "confirmed_horizontal_idor":
      return {
        label: translate("agent:v14AuthzHorizontalIdor"),
        tone: "text-severity-high",
        dot: "bg-severity-high",
      };
    case "confirmed_guarded":
      return {
        label: translate("agent:v14AuthzGuarded", { count: 0 }).replace(/\s*0$/, ""),
        tone: "text-success",
        dot: "bg-success",
      };
    default:
      return {
        label: verdict,
        tone: "text-muted-foreground",
        dot: "bg-muted-foreground/50",
      };
  }
}
