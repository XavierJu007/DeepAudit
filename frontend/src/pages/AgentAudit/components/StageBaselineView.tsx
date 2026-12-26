import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { ArrowUpRight, Check, ChevronDown, ShieldAlert } from "lucide-react";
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
import type { ProjectCodeStats } from "@/shared/api/projects";
import { cn } from "@/shared/utils/utils";
import { formatTitle, isTaskRunning } from "../utils";

interface ScanBreakdownEntryDir {
  dir: string;
  count: number;
}

interface ScanBreakdownDangerousOp {
  name: string;
  category: string;
  count: number;
}

interface ScanBreakdownSignalRule {
  rule_id: string;
  label: string;
  files_count: number;
  hits: number;
  triaged: number;
}

interface ScanBreakdownLike {
  files_scanned?: number;
  entrypoints_total?: number;
  entrypoint_dir_count?: number;
  entrypoint_dirs?: ScanBreakdownEntryDir[];
  dangerous_ops_total?: number;
  dangerous_op_categories?: number;
  dangerous_ops?: ScanBreakdownDangerousOp[];
  signal_rules?: ScanBreakdownSignalRule[];
}

interface ReconOfflineHitLike {
  pattern_id?: string;
  title?: string;
  title_zh?: string;
  category?: string;
  file_path?: string;
}

type ReachabilityStatus = "reachable" | "imported_only" | "unreachable";

interface DependencyCveLike {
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

interface BusinessLogicAnomalyLike {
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

interface PoisoningAlertLike {
  kind?: string;
  file_path?: string;
  line?: number;
  severity?: string;
  excerpt?: string;
}

interface ReconSummaryLike {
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

interface ReconModelLike {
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

function asObjectRecord(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

function asScanBreakdown(value: unknown): ScanBreakdownLike | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as ScanBreakdownLike;
}

function asReconModel(value: unknown): ReconModelLike | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as ReconModelLike;
}

function asDependencyCves(value: unknown): DependencyCveLike[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (item): item is DependencyCveLike =>
      Boolean(item) && typeof item === "object" && !Array.isArray(item),
  );
}

function asBusinessLogicAnomalies(value: unknown): BusinessLogicAnomalyLike[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (item): item is BusinessLogicAnomalyLike =>
      Boolean(item) && typeof item === "object" && !Array.isArray(item),
  );
}

function asPoisoningAlerts(value: unknown): PoisoningAlertLike[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (item): item is PoisoningAlertLike =>
      Boolean(item) && typeof item === "object" && !Array.isArray(item),
  );
}

function normalizeReachability(value: unknown): ReachabilityStatus | null {
  if (typeof value !== "string") return null;
  const norm = value.trim().toLowerCase();
  if (norm === "reachable" || norm === "imported_only" || norm === "unreachable") {
    return norm;
  }
  return null;
}

function readSummaryCount(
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

const REACHABILITY_RANK: Record<ReachabilityStatus, number> = {
  reachable: 0,
  imported_only: 1,
  unreachable: 2,
};

const SEVERITY_RANK: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const SEVERITY_DOT_CLASS: Record<string, string> = {
  critical: "bg-severity-critical",
  high: "bg-severity-high",
  medium: "bg-severity-medium",
  low: "bg-severity-low",
  info: "bg-severity-info",
};

const SEVERITY_TEXT_CLASS: Record<string, string> = {
  critical: "text-severity-critical",
  high: "text-severity-high",
  medium: "text-severity-medium",
  low: "text-severity-low",
  info: "text-severity-info",
};

function looksLikeSourceFilePath(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || /\s/.test(trimmed)) return false;
  if (trimmed.startsWith("/") || /^https?:\/\//i.test(trimmed)) return false;
  return trimmed.includes("/") || /\.[A-Za-z0-9]{1,8}$/.test(trimmed);
}

function dirOfPath(rawPath: string): string {
  const cleaned = rawPath.replace(/\\/g, "/").replace(/^\/+/, "").trim();
  if (!cleaned) return ".";
  const parts = cleaned.split("/").filter(Boolean);
  if (parts.length <= 1) return ".";
  return parts.slice(0, -1).join("/");
}

const DEFAULT_RULE_ROWS = 10;
const DEFAULT_BAR_ROWS = 6;
const DEFAULT_SCA_ROWS = 6;
const DEFAULT_BIZLOGIC_ROWS = 6;
const DEFAULT_POISONING_ROWS = 5;

export interface StageBaselineViewProps {
  task: AgentTask;
  signals: AuditSastSignal[] | null;
  slices: AuditSlice[] | null;
  onOpenSignal?: (signalId: string) => void;
  onJumpSignals?: () => void;
}

export function StageBaselineView({
  task,
  signals,
  slices,
  onOpenSignal,
  onJumpSignals,
}: StageBaselineViewProps) {
  const { t: translate, i18n } = useTranslation();
  const isZh = (i18n.resolvedLanguage || i18n.language || "").toLowerCase().startsWith("zh");
  const [expandRules, setExpandRules] = useState(false);
  const [expandOps, setExpandOps] = useState(false);
  const [expandDirs, setExpandDirs] = useState(false);
  const [expandScaList, setExpandScaList] = useState(true);
  const [showAllSca, setShowAllSca] = useState(false);
  const [expandBizLogic, setExpandBizLogic] = useState(false);
  const [expandPoisoning, setExpandPoisoning] = useState(false);

  const scanBreakdown = useMemo(
    () => asScanBreakdown(task.repo_stats?.scan_breakdown),
    [task.repo_stats],
  );
  const reconModel = useMemo(
    () =>
      asReconModel(task.repo_stats?.recon_model) ??
      asReconModel(task.attack_surface_summary?.recon_model),
    [task.repo_stats, task.attack_surface_summary],
  );
  const codeStats = useMemo<ProjectCodeStats | null>(() => {
    const raw = asObjectRecord(task.attack_surface_summary?.code_stats);
    if (!raw || raw.available !== true) return null;
    return raw as unknown as ProjectCodeStats;
  }, [task.attack_surface_summary]);
  const topCodeLanguages = useMemo(() => {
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
  }, [codeStats]);

  // Representative first signal ID per rule_id for click-through inspection
  const firstSignalIdByRule = useMemo(() => {
    const map = new Map<string, string>();
    for (const sig of signals ?? []) {
      if (sig.rule_id && !map.has(sig.rule_id)) {
        map.set(sig.rule_id, sig.id);
      }
    }
    return map;
  }, [signals]);

  // 1. Files scanned
  const filesScanned = useMemo(() => {
    if (typeof scanBreakdown?.files_scanned === "number") return scanBreakdown.files_scanned;
    if (typeof reconModel?.summary?.files_indexed === "number") return reconModel.summary.files_indexed;
    return task.indexed_files || task.total_files || 0;
  }, [scanBreakdown?.files_scanned, reconModel?.summary?.files_indexed, task.indexed_files, task.total_files]);

  // 2. Entrypoint directories (backend breakdown with historical fallback)
  const entrypointDirs = useMemo<ScanBreakdownEntryDir[]>(() => {
    const raw = scanBreakdown?.entrypoint_dirs;
    if (Array.isArray(raw) && raw.length > 0) {
      return raw
        .filter((item): item is ScanBreakdownEntryDir => typeof item?.dir === "string" && typeof item?.count === "number")
        .sort((a, b) => b.count - a.count);
    }
    const counts = new Map<string, number>();
    const bump = (path: unknown) => {
      if (typeof path !== "string" || !path.trim()) return;
      const dir = dirOfPath(path);
      counts.set(dir, (counts.get(dir) ?? 0) + 1);
    };
    const extracted =
      task.attack_surface_summary?.entrypoints ?? task.attack_surface_summary?.entry_points;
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
    if (counts.size === 0 && Array.isArray(reconModel?.route_anomalies)) {
      for (const item of reconModel.route_anomalies) bump(item.file_path);
    }
    return Array.from(counts.entries())
      .map(([dir, count]) => ({ dir, count }))
      .sort((a, b) => b.count - a.count);
  }, [scanBreakdown?.entrypoint_dirs, task.attack_surface_summary, slices, reconModel?.route_anomalies]);

  const entrypointsTotal = useMemo(() => {
    if (typeof scanBreakdown?.entrypoints_total === "number") return scanBreakdown.entrypoints_total;
    if (typeof reconModel?.summary?.entrypoints_count === "number") return reconModel.summary.entrypoints_count;
    return entrypointDirs.reduce((sum, item) => sum + item.count, 0);
  }, [scanBreakdown?.entrypoints_total, reconModel?.summary?.entrypoints_count, entrypointDirs]);

  const entrypointDirCount = useMemo(() => {
    if (typeof scanBreakdown?.entrypoint_dir_count === "number") return scanBreakdown.entrypoint_dir_count;
    return entrypointDirs.length;
  }, [scanBreakdown?.entrypoint_dir_count, entrypointDirs.length]);

  // 3. Dangerous operations (backend breakdown with historical fallback)
  const dangerousOps = useMemo<ScanBreakdownDangerousOp[]>(() => {
    const raw = scanBreakdown?.dangerous_ops;
    if (Array.isArray(raw) && raw.length > 0) {
      return raw
        .filter((item): item is ScanBreakdownDangerousOp => typeof item?.name === "string" && typeof item?.count === "number")
        .sort((a, b) => b.count - a.count);
    }
    const map = new Map<string, ScanBreakdownDangerousOp>();
    for (const hit of reconModel?.offline_hits ?? []) {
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
  }, [scanBreakdown?.dangerous_ops, reconModel?.offline_hits, signals, isZh]);

  const dangerousOpsTotal = useMemo(() => {
    if (typeof scanBreakdown?.dangerous_ops_total === "number") return scanBreakdown.dangerous_ops_total;
    if (typeof reconModel?.summary?.offline_hits_count === "number") return reconModel.summary.offline_hits_count;
    return dangerousOps.reduce((sum, item) => sum + item.count, 0);
  }, [scanBreakdown?.dangerous_ops_total, reconModel?.summary?.offline_hits_count, dangerousOps]);

  const dangerousOpCategories = useMemo(() => {
    if (typeof scanBreakdown?.dangerous_op_categories === "number") {
      return scanBreakdown.dangerous_op_categories;
    }
    return new Set(dangerousOps.map((item) => item.category).filter(Boolean)).size;
  }, [scanBreakdown?.dangerous_op_categories, dangerousOps]);

  // 4. Signal rules triage table (backend breakdown with live signals fallback)
  const signalRules = useMemo<ScanBreakdownSignalRule[]>(() => {
    const raw = scanBreakdown?.signal_rules;
    if (Array.isArray(raw) && raw.length > 0) {
      return raw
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
    const offline = reconModel?.offline_hits ?? [];
    if (offline.length > 0) {
      const grouped = new Map<string, { rule_id: string; label: string; files: Set<string>; hits: number }>();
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
  }, [scanBreakdown?.signal_rules, signals, reconModel?.offline_hits, isZh]);

  const totalSignalHits = useMemo(() => {
    if (signals && signals.length > 0) return signals.length;
    if (task.signals_total > 0) return task.signals_total;
    return signalRules.reduce((sum, r) => sum + r.hits, 0);
  }, [signals, task.signals_total, signalRules]);

  const totalSignalTriaged = useMemo(() => {
    if (signals && signals.length > 0) {
      return signals.filter((s) => s.triage_status && s.triage_status !== "pending").length;
    }
    if (task.signals_triaged > 0) return task.signals_triaged;
    return signalRules.reduce((sum, r) => sum + r.triaged, 0);
  }, [signals, task.signals_triaged, signalRules]);

  const multiHopChainsCount = useMemo(() => {
    const rawChains = task.repo_stats?.call_chains;
    if (Array.isArray(rawChains) && rawChains.length > 0) return rawChains.length;
    return reconModel?.summary?.candidate_paths_count ?? 0;
  }, [task.repo_stats, reconModel?.summary?.candidate_paths_count]);

  const isBaselineRunning =
    isTaskRunning(task.status) &&
    ["baseline", "recon", "indexing", "initializing", ""].includes((task.current_phase ?? "").toLowerCase());

  const sandboxLabel = useMemo(() => {
    if (task.verification_level === "sandbox") {
      return translate("agent:stageBaselineSandboxEnabled", { defaultValue: "沙箱已启用" });
    }
    if (task.verification_level === "analysis_only") {
      return translate("agent:stageBaselineAnalysisOnly", { defaultValue: "仅代码分析" });
    }
    return translate("agent:stageBaselineOfflineStatic", { defaultValue: "离线静态分析" });
  }, [task.verification_level, translate]);

  const stackTags = useMemo(() => {
    const langs = Array.isArray(reconModel?.languages) ? reconModel.languages : [];
    const fws = Array.isArray(reconModel?.frameworks) ? reconModel.frameworks : [];
    return [...langs, ...fws].filter((v): v is string => typeof v === "string" && v.trim().length > 0);
  }, [reconModel?.languages, reconModel?.frameworks]);

  // 5. Reachable SCA (defensively reads repo_stats.dependency_cves or recon_model.dependency_cves)
  const dependencyCves = useMemo<DependencyCveLike[]>(() => {
    const topLevel = asDependencyCves(task.repo_stats?.dependency_cves);
    const nested = asDependencyCves(reconModel?.dependency_cves);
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
  }, [task.repo_stats, reconModel?.dependency_cves]);

  const scaSummary = useMemo(() => {
    const topSummary = asObjectRecord(task.repo_stats?.summary);
    const reconSummary = reconModel?.summary;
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
      readSummaryCount("reachable_cves_count", reconSummary, topSummary, task.repo_stats) ??
      arrReachable;
    const importedOnly =
      readSummaryCount("imported_only_cves_count", reconSummary, topSummary, task.repo_stats) ??
      arrImported;
    const unreachable =
      readSummaryCount("unreachable_cves_count", reconSummary, topSummary, task.repo_stats) ??
      arrUnreachable;
    const total = Math.max(dependencyCves.length, reachable + importedOnly + unreachable);
    return { reachable, importedOnly, unreachable, total };
  }, [dependencyCves, reconModel?.summary, task.repo_stats]);

  // 6. Business Logic / IDOR Anomalies
  const businessLogicAnomalies = useMemo<BusinessLogicAnomalyLike[]>(() => {
    const topLevel = asBusinessLogicAnomalies(task.repo_stats?.business_logic_anomalies);
    const nested = asBusinessLogicAnomalies(reconModel?.business_logic_anomalies);
    const v14Hyp =
      asObjectRecord(task.attack_surface_summary?.business_logic_hypotheses) ??
      asObjectRecord(task.repo_stats?.business_logic_hypotheses);
    const fromV14 = asBusinessLogicAnomalies(v14Hyp?.anomalies);
    const source = topLevel.length > 0 ? topLevel : nested.length > 0 ? nested : fromV14;
    return [...source].sort((a, b) => {
      const sa = SEVERITY_RANK[(a.severity || "medium").toLowerCase()] ?? 4;
      const sb = SEVERITY_RANK[(b.severity || "medium").toLowerCase()] ?? 4;
      if (sa !== sb) return sa - sb;
      return (a.file_path || "").localeCompare(b.file_path || "") || (a.line ?? 0) - (b.line ?? 0);
    });
  }, [task.repo_stats, task.attack_surface_summary, reconModel?.business_logic_anomalies]);

  const businessLogicTotal = useMemo(() => {
    const topSummary = asObjectRecord(task.repo_stats?.summary);
    const fromSummary = readSummaryCount(
      "business_logic_anomalies_count",
      reconModel?.summary,
      topSummary,
      task.repo_stats,
    );
    return Math.max(businessLogicAnomalies.length, fromSummary ?? 0);
  }, [businessLogicAnomalies.length, reconModel?.summary, task.repo_stats]);

  // 7. Prompt Injection / Trojan Source Poisoning Alerts
  const poisoningAlerts = useMemo<PoisoningAlertLike[]>(() => {
    const nested = asPoisoningAlerts(reconModel?.poisoning_alerts);
    const topLevel = asPoisoningAlerts(task.repo_stats?.poisoning_alerts);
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
  }, [reconModel?.poisoning_alerts, task.repo_stats]);

  const visiblePoisoningAlerts = expandPoisoning
    ? poisoningAlerts
    : poisoningAlerts.slice(0, DEFAULT_POISONING_ROWS);
  const hiddenPoisoningCount = Math.max(0, poisoningAlerts.length - visiblePoisoningAlerts.length);

  const poisoningKindLabel = (rawKind?: string): string => {
    const norm = (rawKind || "").trim().toLowerCase();
    switch (norm) {
      case "trojan_source_bidi":
        return translate("agent:poisoningKindTrojanBidi", {
          defaultValue: "Trojan Source BiDi 隐蔽字符",
        });
      case "hidden_zero_width":
        return translate("agent:poisoningKindZeroWidth", {
          defaultValue: "隐藏零宽字符 / BOM",
        });
      case "delimiter_spoofing":
        return translate("agent:poisoningKindDelimiterSpoofing", {
          defaultValue: "围栏标签伪造",
        });
      case "llm_control_token":
        return translate("agent:poisoningKindControlToken", {
          defaultValue: "LLM 控制令牌注入",
        });
      case "prompt_injection_override":
        return translate("agent:poisoningKindPromptOverride", {
          defaultValue: "提示词越权覆写",
        });
      case "verdict_manipulation":
        return translate("agent:poisoningKindVerdictManipulation", {
          defaultValue: "裁决操纵注入",
        });
      case "waf_fp_laundering":
        return translate("agent:poisoningKindWafLaundering", {
          defaultValue: "WAF 误报洗白声明",
        });
      case "spoofed_tool_call":
        return translate("agent:poisoningKindSpoofedToolCall", {
          defaultValue: "伪造工具调用载荷",
        });
      default:
        return rawKind || translate("agent:poisoningKindUnknown", { defaultValue: "疑似投毒" });
    }
  };

  const visibleCves = showAllSca ? dependencyCves : dependencyCves.slice(0, DEFAULT_SCA_ROWS);
  const hiddenCvesCount = Math.max(0, dependencyCves.length - visibleCves.length);

  const visibleAnomalies = expandBizLogic
    ? businessLogicAnomalies
    : businessLogicAnomalies.slice(0, DEFAULT_BIZLOGIC_ROWS);
  const hiddenAnomaliesCount = Math.max(0, businessLogicAnomalies.length - visibleAnomalies.length);

  const visibleRules = expandRules ? signalRules : signalRules.slice(0, DEFAULT_RULE_ROWS);
  const hiddenRulesCount = Math.max(0, signalRules.length - visibleRules.length);

  const visibleOps = expandOps ? dangerousOps : dangerousOps.slice(0, DEFAULT_BAR_ROWS);
  const hiddenOpsCount = Math.max(0, dangerousOps.length - visibleOps.length);
  const maxOpCount = dangerousOps[0]?.count || 1;

  const visibleDirs = expandDirs ? entrypointDirs : entrypointDirs.slice(0, DEFAULT_BAR_ROWS);
  const hiddenDirsCount = Math.max(0, entrypointDirs.length - visibleDirs.length);
  const maxDirCount = entrypointDirs[0]?.count || 1;

  // v14 optional deterministic baseline panels (gracefully omitted on pre-v14 tasks)
  const [expandTruth, setExpandTruth] = useState(false);
  const [expandAuthz, setExpandAuthz] = useState(false);
  const [expandSecondOrder, setExpandSecondOrder] = useState(false);
  const [expandGadgets, setExpandGadgets] = useState(false);
  const [expandFullstack, setExpandFullstack] = useState(false);

  const liveGate = useMemo<LiveConfirmationGateSummary | null>(() => {
    const raw =
      asObjectRecord(task.attack_surface_summary?.live_confirmation_gate) ??
      asObjectRecord(task.repo_stats?.live_confirmation_gate);
    if (!raw) return null;
    const hasCount = [
      raw.live_confirmed_count,
      raw.high_critical_needs_review_count,
      raw.live_confirmed_chains_count,
      raw.static_hypothesis_chains_count,
    ].some((v) => typeof v === "number" && Number.isFinite(v));
    return hasCount ? (raw as LiveConfirmationGateSummary) : null;
  }, [task.attack_surface_summary, task.repo_stats]);

  const frameworkTruth = useMemo<FrameworkTruthSummary | null>(() => {
    const raw =
      asObjectRecord(task.attack_surface_summary?.framework_truth) ??
      asObjectRecord(task.repo_stats?.framework_truth);
    if (!raw) return null;
    const facts = Array.isArray(raw.config_facts) ? raw.config_facts : [];
    const rules = Array.isArray(raw.filter_rules) ? raw.filter_rules : [];
    const bindings = Array.isArray(raw.sql_binding_sites) ? raw.sql_binding_sites : [];
    const anon = Array.isArray(raw.anonymous_paths) ? raw.anonymous_paths : [];
    const fws = Array.isArray(raw.frameworks) ? raw.frameworks : [];
    if (facts.length + rules.length + bindings.length + anon.length + fws.length === 0) return null;
    return raw as FrameworkTruthSummary;
  }, [task.attack_surface_summary, task.repo_stats]);

  const liveAuthzProbe = useMemo<LiveAuthzProbeSummary | null>(() => {
    const raw =
      asObjectRecord(task.attack_surface_summary?.live_authz_probe) ??
      asObjectRecord(task.repo_stats?.live_authz_probe);
    if (!raw) return null;
    const findingsList = Array.isArray(raw.findings) ? raw.findings : [];
    const guardedList = Array.isArray(raw.guarded_routes) ? raw.guarded_routes : [];
    const probed = typeof raw.routes_probed === "number" ? raw.routes_probed : 0;
    const hasSummary = Boolean(asObjectRecord(raw.summary));
    if (findingsList.length === 0 && guardedList.length === 0 && probed === 0 && !hasSummary) {
      return null;
    }
    return raw as LiveAuthzProbeSummary;
  }, [task.attack_surface_summary, task.repo_stats]);

  const secondOrderBridges = useMemo<SecondOrderBridgesSummary | null>(() => {
    const raw =
      asObjectRecord(task.attack_surface_summary?.second_order_bridges) ??
      asObjectRecord(task.repo_stats?.second_order_bridges);
    if (!raw) return null;
    const chains = Array.isArray(raw.second_order_chains) ? raw.second_order_chains : [];
    const facts = Array.isArray(raw.server_only_storage_facts) ? raw.server_only_storage_facts : [];
    if (chains.length === 0 && facts.length === 0) return null;
    return raw as SecondOrderBridgesSummary;
  }, [task.attack_surface_summary, task.repo_stats]);

  const gadgetReachability = useMemo<GadgetReachabilitySummary | null>(() => {
    const raw =
      asObjectRecord(task.attack_surface_summary?.gadget_reachability) ??
      asObjectRecord(task.repo_stats?.gadget_reachability);
    if (!raw) return null;
    const gadgets = Array.isArray(raw.gadgets) ? raw.gadgets : [];
    if (gadgets.length === 0) return null;
    return raw as GadgetReachabilitySummary;
  }, [task.attack_surface_summary, task.repo_stats]);

  const fullstackGaps = useMemo<FullstackGapsSummary | null>(() => {
    const raw =
      asObjectRecord(task.attack_surface_summary?.fullstack_gaps) ??
      asObjectRecord(task.repo_stats?.fullstack_gaps);
    if (!raw) return null;
    const authz = Array.isArray(raw.frontend_only_authz_gaps) ? raw.frontend_only_authz_gaps : [];
    const xss = Array.isArray(raw.stored_dom_xss_candidates) ? raw.stored_dom_xss_candidates : [];
    const sinks = Array.isArray(raw.client_sinks) ? raw.client_sinks : [];
    if (authz.length === 0 && xss.length === 0 && sinks.length === 0) return null;
    return raw as FullstackGapsSummary;
  }, [task.attack_surface_summary, task.repo_stats]);

  const truthSqlInterpolatedCount = useMemo(() => {
    const sites = Array.isArray(frameworkTruth?.sql_binding_sites)
      ? frameworkTruth.sql_binding_sites
      : [];
    return sites.filter((s) => (s.kind || "").toLowerCase().includes("interp") || (s.snippet || "").includes("${")).length;
  }, [frameworkTruth]);

  const authzVerdictLabel = (verdict: string): { label: string; tone: string; dot: string } => {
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
  };

  return (
    <div className="space-y-6">
      {/* Clean single-line baseline status header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/50 pb-3 text-xs text-muted-foreground">
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
          <span className="inline-flex items-center gap-1.5 font-medium text-foreground">
            <span
              aria-hidden="true"
              className={cn(
                "size-1.5 rounded-full",
                isBaselineRunning ? "bg-primary motion-safe:animate-pulse" : "bg-success",
              )}
            />
            {isBaselineRunning
              ? translate("agent:stageBaselineStatusRunning", { defaultValue: "进行中" })
              : translate("agent:stageBaselineStatusDone", { defaultValue: "已完成" })}
          </span>
          <span aria-hidden="true" className="text-border-strong">·</span>
          <span className="font-mono tabular-nums text-foreground/90">
            {translate("agent:stageBaselineFilesScanned", {
              count: filesScanned,
              defaultValue: "扫了 {{count}} 个文件",
            })}
          </span>
          <span aria-hidden="true" className="text-border-strong">·</span>
          <span>{sandboxLabel}</span>
          {stackTags.length > 0 && (
            <>
              <span aria-hidden="true" className="text-border-strong">·</span>
              <span className="font-mono text-muted-foreground">{stackTags.join(" / ")}</span>
            </>
          )}
        </div>

        {onJumpSignals && (
          <button
            type="button"
            onClick={onJumpSignals}
            className="inline-flex items-center gap-1 text-xs font-medium text-primary transition-colors hover:underline"
          >
            <span>{translate("agent:stageBaselineViewAllSignals", { defaultValue: "查看全部线索" })}</span>
            <ArrowUpRight className="size-3.5" />
          </button>
        )}
      </div>

      {/* 3 Editorial KPI Numbers */}
      <dl className="grid grid-cols-1 divide-y divide-border/50 border-b border-border/50 sm:grid-cols-3 sm:divide-x sm:divide-y-0">
        <div className="py-4 sm:py-5 sm:pr-6">
          <dt className="text-xs font-medium text-muted-foreground">
            {translate("agent:stageBaselineKpiEntrypoints", { defaultValue: "入口" })}
          </dt>
          <dd className="mt-1.5 font-mono text-3xl font-semibold tracking-tight tabular-nums text-foreground">
            {entrypointsTotal.toLocaleString()}
          </dd>
          <p className="mt-1 font-mono text-xs tabular-nums text-muted-foreground">
            {translate("agent:stageBaselineKpiEntryDirs", {
              count: entrypointDirCount,
              defaultValue: "{{count}} 个目录",
            })}
          </p>
        </div>

        <div className="py-4 sm:px-6 sm:py-5">
          <dt className="text-xs font-medium text-muted-foreground">
            {translate("agent:stageBaselineKpiDangerousOps", { defaultValue: "危险操作" })}
          </dt>
          <dd className="mt-1.5 font-mono text-3xl font-semibold tracking-tight tabular-nums text-foreground">
            {dangerousOpsTotal.toLocaleString()}
          </dd>
          <p className="mt-1 font-mono text-xs tabular-nums text-muted-foreground">
            {translate("agent:stageBaselineKpiOpCategories", {
              count: dangerousOpCategories,
              defaultValue: "{{count}} 类风险原语",
            })}
          </p>
        </div>

        <div className="py-4 sm:py-5 sm:pl-6">
          <dt className="text-xs font-medium text-muted-foreground">
            {translate("agent:stageBaselineKpiSignals", { defaultValue: "扫描线索" })}
          </dt>
          <dd className="mt-1.5 font-mono text-3xl font-semibold tracking-tight tabular-nums text-foreground">
            {totalSignalHits.toLocaleString()}
          </dd>
          <p className="mt-1 font-mono text-xs tabular-nums text-muted-foreground">
            {translate("agent:stageBaselineKpiRules", {
              count: signalRules.length,
              defaultValue: "{{count}} 条规则",
            })}
            {multiHopChainsCount > 0 && (
              <>
                {" · "}
                <span className="text-primary">
                  {translate("agent:stageBaselineKpiMultiHop", {
                    count: multiHopChainsCount,
                    defaultValue: "{{count}} 条多跳链",
                  })}
                </span>
              </>
            )}
          </p>
        </div>
      </dl>

      {/* Code Volume hairline strip (omitted when unavailable/absent) */}
      {codeStats && (
        <section
          data-code-stats-strip=""
          aria-label={translate("agent:stageBaselineCodeStatsTitle")}
          className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-border/50 pb-3.5 text-xs"
        >
          <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1 font-mono tabular-nums">
            <span className="font-sans font-medium text-muted-foreground">
              {translate("agent:stageBaselineCodeStatsTitle")}
            </span>
            <span className="font-semibold text-foreground">
              {translate("agent:stageBaselineCodeStatsTotal", {
                total: (codeStats.total_lines ?? 0).toLocaleString(),
              })}
            </span>
            <span aria-hidden="true" className="text-border-strong">·</span>
            <span className="inline-flex items-center gap-1.5 text-severity-low">
              <span aria-hidden="true" className="size-1.5 rounded-full bg-severity-low" />
              {translate("agent:stageBaselineCodeStatsFrontend", {
                value: (codeStats.frontend_lines ?? 0).toLocaleString(),
              })}
            </span>
            <span aria-hidden="true" className="text-border-strong">·</span>
            <span className="inline-flex items-center gap-1.5 text-primary">
              <span aria-hidden="true" className="size-1.5 rounded-full bg-primary" />
              {translate("agent:stageBaselineCodeStatsBackend", {
                value: (codeStats.backend_lines ?? 0).toLocaleString(),
              })}
            </span>
            {typeof codeStats.total_files === "number" && (
              <>
                <span aria-hidden="true" className="text-border-strong">·</span>
                <span className="text-muted-foreground">
                  {translate("agent:stageBaselineCodeStatsFiles", {
                    value: codeStats.total_files.toLocaleString(),
                  })}
                </span>
              </>
            )}
          </div>
          {topCodeLanguages.length > 0 && (
            <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground">
              {topCodeLanguages.map((item) => (
                <span key={item.language} className="whitespace-nowrap">
                  <span className="text-foreground/90">{item.language}</span>{" "}
                  {item.percentage.toFixed(1)}%
                </span>
              ))}
            </div>
          )}
        </section>
      )}

      {/* Prompt Injection / Trojan Source Warning Strip (omitted when absent/empty) */}
      {poisoningAlerts.length > 0 && (
        <section
          aria-label={translate("agent:stageBaselinePoisoningTitle", {
            defaultValue: "提示词投毒与 Trojan Source 告警",
          })}
          data-poisoning-strip=""
          className="space-y-2.5 border-l-2 border-severity-high bg-severity-high/[0.04] py-3 pl-3.5 pr-3"
        >
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <ShieldAlert className="size-4 shrink-0 text-severity-high" />
              <h3 className="text-sm font-semibold text-foreground">
                {translate("agent:stageBaselinePoisoningTitle", {
                  defaultValue: "提示词投毒与 Trojan Source 告警",
                })}
              </h3>
              <span className="font-mono text-xs font-medium tabular-nums text-severity-high">
                {translate("agent:stageBaselinePoisoningCount", {
                  count: poisoningAlerts.length,
                  defaultValue: "{{count}} 条告警",
                })}
              </span>
            </div>
            <span className="text-[11px] text-muted-foreground">
              {translate("agent:stageBaselinePoisoningHint", {
                defaultValue: "仓库源码中检测到可疑指令注入或隐蔽字符，审计上下文已自动隔离中和。",
              })}
            </span>
          </div>

          <ul className="divide-y divide-border/40 border-t border-border/50 text-xs">
            {visiblePoisoningAlerts.map((alert, idx) => {
              const sev = (alert.severity || "medium").toLowerCase();
              const loc = alert.file_path
                ? typeof alert.line === "number" && alert.line > 0
                  ? `${alert.file_path}:${alert.line}`
                  : alert.file_path
                : "";
              return (
                <li
                  key={`${alert.kind || "alert"}-${alert.file_path || idx}-${alert.line || idx}-${idx}`}
                  data-poisoning-kind={alert.kind || "unknown"}
                  className="space-y-1 py-2"
                >
                  <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
                    <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-0.5">
                      <span
                        className={cn(
                          "inline-flex shrink-0 items-center gap-1 font-mono text-[11px] font-semibold uppercase",
                          SEVERITY_TEXT_CLASS[sev] ?? SEVERITY_TEXT_CLASS.medium,
                        )}
                      >
                        <span
                          aria-hidden="true"
                          className={cn(
                            "size-1.5 rounded-full",
                            SEVERITY_DOT_CLASS[sev] ?? SEVERITY_DOT_CLASS.medium,
                          )}
                        />
                        {sev}
                      </span>
                      <span className="font-medium text-foreground">
                        {poisoningKindLabel(alert.kind)}
                      </span>
                      {alert.kind && (
                        <span className="font-mono text-[11px] text-muted-foreground">
                          {alert.kind}
                        </span>
                      )}
                    </div>
                    {loc && (
                      <span className="break-all font-mono text-[11px] text-muted-foreground">
                        {loc}
                      </span>
                    )}
                  </div>
                  {alert.excerpt && (
                    <p className="overflow-x-auto break-all bg-surface-sunken/70 px-2 py-1 font-mono text-[11px] text-foreground/85">
                      {alert.excerpt}
                    </p>
                  )}
                </li>
              );
            })}
          </ul>

          {(hiddenPoisoningCount > 0 ||
            (expandPoisoning && poisoningAlerts.length > DEFAULT_POISONING_ROWS)) && (
            <button
              type="button"
              onClick={() => setExpandPoisoning((prev) => !prev)}
              className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
            >
              <span>
                {expandPoisoning
                  ? translate("agent:stageCollapseList", { defaultValue: "收起" })
                  : translate("agent:stageExpandRemaining", {
                      count: hiddenPoisoningCount,
                      defaultValue: "展开其余 {{count}} 项",
                    })}
              </span>
              <ChevronDown
                className={cn("size-3.5 transition-transform", expandPoisoning && "rotate-180")}
              />
            </button>
          )}
        </section>
      )}

      {/* Signal Triage Ledger Table */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h3 className="text-sm font-semibold text-foreground">
            {translate("agent:stageBaselineSignalTableTitle", { defaultValue: "扫描线索核对表" })}
          </h3>
          <span className="font-mono text-xs tabular-nums text-muted-foreground">
            {translate("agent:stageBaselineTriagedSummary", {
              triaged: totalSignalTriaged,
              total: totalSignalHits,
              defaultValue: "已核对 {{triaged}} / {{total}}",
            })}
          </span>
        </div>

        {signalRules.length === 0 ? (
          <p className="border-y border-border/50 py-6 text-center text-xs text-muted-foreground">
            {translate("agent:stageBaselineNoSignals", {
              defaultValue: "基线侦察未产生静态规则线索。",
            })}
          </p>
        ) : (
          <div className="overflow-x-auto border-y border-border/60">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-border/60 text-[11px] font-medium text-muted-foreground">
                  <th scope="col" className="py-2 pr-4 font-medium">
                    {translate("agent:stageBaselineColRule", { defaultValue: "规则" })}
                  </th>
                  <th scope="col" className="w-24 px-3 py-2 text-right font-medium">
                    {translate("agent:stageBaselineColFiles", { defaultValue: "涉及文件" })}
                  </th>
                  <th scope="col" className="w-20 px-3 py-2 text-right font-medium">
                    {translate("agent:stageBaselineColHits", { defaultValue: "命中" })}
                  </th>
                  <th scope="col" className="w-32 py-2 pl-3 text-right font-medium">
                    {translate("agent:stageBaselineColTriaged", { defaultValue: "已核对" })}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/40">
                {visibleRules.map((rule) => {
                  const sigId = firstSignalIdByRule.get(rule.rule_id);
                  const allTriaged = rule.hits > 0 && rule.triaged >= rule.hits;
                  const ratio = rule.hits > 0 ? Math.min(100, Math.round((rule.triaged / rule.hits) * 100)) : 0;
                  const clickable = Boolean((onOpenSignal && sigId) || onJumpSignals);

                  return (
                    <tr key={rule.rule_id} className="transition-colors hover:bg-surface-hover/40">
                      <td className="py-2.5 pr-4 align-top">
                        {clickable ? (
                          <button
                            type="button"
                            onClick={() => {
                              if (onOpenSignal && sigId) onOpenSignal(sigId);
                              else onJumpSignals?.();
                            }}
                            className="group inline-flex flex-col text-left focus-visible:outline-none"
                          >
                            <span className="break-all font-mono font-medium text-foreground group-hover:text-primary group-hover:underline">
                              {rule.rule_id}
                            </span>
                            {rule.label && rule.label !== rule.rule_id && (
                              <span className="mt-0.5 line-clamp-1 text-[11px] text-muted-foreground">
                                {rule.label}
                              </span>
                            )}
                          </button>
                        ) : (
                          <div className="flex flex-col">
                            <span className="break-all font-mono font-medium text-foreground">
                              {rule.rule_id}
                            </span>
                            {rule.label && rule.label !== rule.rule_id && (
                              <span className="mt-0.5 line-clamp-1 text-[11px] text-muted-foreground">
                                {rule.label}
                              </span>
                            )}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2.5 text-right align-top font-mono tabular-nums text-muted-foreground">
                        {rule.files_count}
                      </td>
                      <td className="px-3 py-2.5 text-right align-top font-mono font-medium tabular-nums text-foreground">
                        {rule.hits}
                      </td>
                      <td className="py-2.5 pl-3 text-right align-top font-mono tabular-nums">
                        <div className="inline-flex items-center justify-end gap-1.5">
                          {allTriaged && <Check className="size-3 text-success" />}
                          <span className={cn(allTriaged ? "text-success" : "text-muted-foreground")}>
                            {rule.triaged}/{rule.hits}
                          </span>
                        </div>
                        <div className="ml-auto mt-1 h-0.5 w-16 overflow-hidden bg-border/50">
                          <div
                            className={cn("h-full", allTriaged ? "bg-success" : "bg-primary/75")}
                            style={{ width: `${ratio}%` }}
                          />
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {(hiddenRulesCount > 0 || (expandRules && signalRules.length > DEFAULT_RULE_ROWS)) && (
          <button
            type="button"
            onClick={() => setExpandRules((prev) => !prev)}
            className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
          >
            <span>
              {expandRules
                ? translate("agent:stageCollapseList", { defaultValue: "收起" })
                : translate("agent:stageExpandRemaining", {
                    count: hiddenRulesCount,
                    defaultValue: "展开其余 {{count}} 项",
                  })}
            </span>
            <ChevronDown className={cn("size-3.5 transition-transform", expandRules && "rotate-180")} />
          </button>
        )}
      </section>

      {/* Side-by-side Proportional Horizontal Bar Lists */}
      <div className="grid grid-cols-1 gap-8 pt-1 lg:grid-cols-2">
        {/* Left: Dangerous Operations Distribution */}
        <section className="space-y-3">
          <div className="flex items-baseline justify-between gap-2 border-b border-border/60 pb-2">
            <h3 className="text-sm font-semibold text-foreground">
              {translate("agent:stageBaselineDangerousOpsDist", { defaultValue: "危险操作分布" })}
            </h3>
            <span className="font-mono text-xs tabular-nums text-muted-foreground">
              {dangerousOpsTotal}
            </span>
          </div>

          {dangerousOps.length === 0 ? (
            <p className="py-4 text-xs text-muted-foreground">
              {translate("agent:stageBaselineNoDangerousOps", {
                defaultValue: "未检测到危险操作命中。",
              })}
            </p>
          ) : (
            <>
              <ul className="space-y-2.5">
                {visibleOps.map((item) => {
                  const pct = Math.max(3, Math.round((item.count / maxOpCount) * 100));
                  return (
                    <li key={`${item.category}-${item.name}`} className="space-y-1">
                      <div className="flex items-baseline justify-between gap-3 text-xs">
                        <div className="flex min-w-0 items-baseline gap-2">
                          <span className="truncate font-medium text-foreground" title={item.name}>
                            {item.name}
                          </span>
                          {item.category && (
                            <span className="shrink-0 font-mono text-[10px] text-muted-foreground">
                              {item.category}
                            </span>
                          )}
                        </div>
                        <span className="shrink-0 font-mono tabular-nums text-foreground">
                          {item.count}
                        </span>
                      </div>
                      <div className="h-1 w-full overflow-hidden bg-border/40">
                        <div
                          className="h-full bg-severity-high/80"
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </li>
                  );
                })}
              </ul>
              {(hiddenOpsCount > 0 || (expandOps && dangerousOps.length > DEFAULT_BAR_ROWS)) && (
                <button
                  type="button"
                  onClick={() => setExpandOps((prev) => !prev)}
                  className="inline-flex items-center gap-1 pt-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
                >
                  <span>
                    {expandOps
                      ? translate("agent:stageCollapseList", { defaultValue: "收起" })
                      : translate("agent:stageExpandRemaining", {
                          count: hiddenOpsCount,
                          defaultValue: "展开其余 {{count}} 项",
                        })}
                  </span>
                  <ChevronDown className={cn("size-3.5 transition-transform", expandOps && "rotate-180")} />
                </button>
              )}
            </>
          )}
        </section>

        {/* Right: Entrypoint Directory Distribution */}
        <section className="space-y-3">
          <div className="flex items-baseline justify-between gap-2 border-b border-border/60 pb-2">
            <h3 className="text-sm font-semibold text-foreground">
              {translate("agent:stageBaselineEntryDirsDist", { defaultValue: "入口目录分布" })}
            </h3>
            <span className="font-mono text-xs tabular-nums text-muted-foreground">
              {entrypointsTotal}
            </span>
          </div>

          {entrypointDirs.length === 0 ? (
            <p className="py-4 text-xs text-muted-foreground">
              {translate("agent:stageBaselineNoEntryDirs", {
                defaultValue: "未提取到入口目录分布。",
              })}
            </p>
          ) : (
            <>
              <ul className="space-y-2.5">
                {visibleDirs.map((item) => {
                  const pct = Math.max(3, Math.round((item.count / maxDirCount) * 100));
                  return (
                    <li key={item.dir} className="space-y-1">
                      <div className="flex items-baseline justify-between gap-3 text-xs">
                        <span className="min-w-0 truncate font-mono text-foreground" title={item.dir}>
                          {item.dir}
                        </span>
                        <span className="shrink-0 font-mono tabular-nums text-foreground">
                          {item.count}
                        </span>
                      </div>
                      <div className="h-1 w-full overflow-hidden bg-border/40">
                        <div
                          className="h-full bg-primary/75"
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </li>
                  );
                })}
              </ul>
              {(hiddenDirsCount > 0 || (expandDirs && entrypointDirs.length > DEFAULT_BAR_ROWS)) && (
                <button
                  type="button"
                  onClick={() => setExpandDirs((prev) => !prev)}
                  className="inline-flex items-center gap-1 pt-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
                >
                  <span>
                    {expandDirs
                      ? translate("agent:stageCollapseList", { defaultValue: "收起" })
                      : translate("agent:stageExpandRemaining", {
                          count: hiddenDirsCount,
                          defaultValue: "展开其余 {{count}} 项",
                        })}
                  </span>
                  <ChevronDown className={cn("size-3.5 transition-transform", expandDirs && "rotate-180")} />
                </button>
              )}
            </>
          )}
        </section>
      </div>

      {/* Reachable SCA Summary & Expandable CVE List */}
      {scaSummary.total > 0 && (
        <section
          aria-label={translate("agent:stageBaselineScaTitle", {
            defaultValue: "可达依赖漏洞 (Reachable SCA)",
          })}
          className="space-y-3 border-t border-border/50 pt-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
              <h3 className="text-sm font-semibold text-foreground">
                {translate("agent:stageBaselineScaTitle", {
                  defaultValue: "可达依赖漏洞 (Reachable SCA)",
                })}
              </h3>
              <span
                data-sca-summary=""
                className="inline-flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-xs tabular-nums"
              >
                <span
                  className={cn(
                    "inline-flex items-center gap-1.5",
                    scaSummary.reachable > 0
                      ? "font-semibold text-severity-critical"
                      : "text-muted-foreground",
                  )}
                >
                  <span
                    aria-hidden="true"
                    className={cn(
                      "size-1.5 rounded-full",
                      scaSummary.reachable > 0 ? "bg-severity-critical" : "bg-muted-foreground/40",
                    )}
                  />
                  {translate("agent:stageBaselineScaReachable", { defaultValue: "可达" })}{" "}
                  {scaSummary.reachable}
                </span>
                <span aria-hidden="true" className="text-border-strong">
                  ·
                </span>
                <span
                  className={cn(
                    "inline-flex items-center gap-1.5",
                    scaSummary.importedOnly > 0
                      ? "font-medium text-warning"
                      : "text-muted-foreground",
                  )}
                >
                  <span
                    aria-hidden="true"
                    className={cn(
                      "size-1.5 rounded-full",
                      scaSummary.importedOnly > 0 ? "bg-warning" : "bg-muted-foreground/40",
                    )}
                  />
                  {translate("agent:stageBaselineScaImportedOnly", { defaultValue: "仅导入" })}{" "}
                  {scaSummary.importedOnly}
                </span>
                <span aria-hidden="true" className="text-border-strong">
                  ·
                </span>
                <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                  <span aria-hidden="true" className="size-1.5 rounded-full bg-muted-foreground/45" />
                  {translate("agent:stageBaselineScaUnreachable", { defaultValue: "未调用" })}{" "}
                  {scaSummary.unreachable}
                </span>
              </span>
            </div>

            {dependencyCves.length > 0 && (
              <button
                type="button"
                aria-expanded={expandScaList}
                onClick={() => setExpandScaList((prev) => !prev)}
                className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
              >
                <span>
                  {expandScaList
                    ? translate("agent:stageBaselineScaCollapseList", {
                        defaultValue: "收起依赖 CVE 明细",
                      })
                    : translate("agent:stageBaselineScaExpandList", {
                        count: dependencyCves.length,
                        defaultValue: "展开依赖 CVE 明细 ({{count}})",
                      })}
                </span>
                <ChevronDown
                  className={cn("size-3.5 transition-transform", expandScaList && "rotate-180")}
                />
              </button>
            )}
          </div>

          {expandScaList && dependencyCves.length > 0 && (
            <>
              <ul className="divide-y divide-border/40 border-y border-border/60 text-xs">
                {visibleCves.map((cve, idx) => {
                  const status = normalizeReachability(cve.reachability);
                  const sev = (cve.severity || "medium").toLowerCase();
                  const evidenceList = Array.isArray(cve.reachability_evidence)
                    ? cve.reachability_evidence.filter(
                        (item): item is string => typeof item === "string" && item.trim().length > 0,
                      )
                    : [];
                  const statusMeta =
                    status === "reachable"
                      ? {
                          label: translate("agent:stageBaselineScaReachable", {
                            defaultValue: "可达",
                          }),
                          dot: "bg-severity-critical",
                          text: "font-semibold text-severity-critical",
                        }
                      : status === "imported_only"
                        ? {
                            label: translate("agent:stageBaselineScaImportedOnly", {
                              defaultValue: "仅导入",
                            }),
                            dot: "bg-warning",
                            text: "font-medium text-warning",
                          }
                        : status === "unreachable"
                          ? {
                              label: translate("agent:stageBaselineScaUnreachable", {
                                defaultValue: "未调用",
                              }),
                              dot: "bg-muted-foreground/45",
                              text: "text-muted-foreground",
                            }
                          : {
                              label: translate("agent:stageBaselineScaUnknown", {
                                defaultValue: "未分类",
                              }),
                              dot: "bg-muted-foreground/35",
                              text: "text-muted-foreground",
                            };

                  return (
                    <li
                      key={`${cve.id || "cve"}-${cve.package || idx}-${idx}`}
                      data-reachability={status ?? "unknown"}
                      className="space-y-1.5 py-2.5 transition-colors hover:bg-surface-hover/40"
                    >
                      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
                        <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1">
                          <span
                            className={cn(
                              "inline-flex shrink-0 items-center gap-1.5 text-[11px]",
                              statusMeta.text,
                            )}
                          >
                            <span
                              aria-hidden="true"
                              className={cn("size-1.5 rounded-full", statusMeta.dot)}
                            />
                            {statusMeta.label}
                          </span>
                          <span
                            className={cn(
                              "inline-flex shrink-0 items-center gap-1 font-mono text-[11px] font-semibold uppercase",
                              SEVERITY_TEXT_CLASS[sev] ?? SEVERITY_TEXT_CLASS.info,
                            )}
                          >
                            <span
                              aria-hidden="true"
                              className={cn(
                                "size-1.5 rounded-full",
                                SEVERITY_DOT_CLASS[sev] ?? SEVERITY_DOT_CLASS.info,
                              )}
                            />
                            {sev}
                          </span>
                          <span className="font-mono font-semibold text-primary">
                            {cve.id || "—"}
                          </span>
                          <span className="break-all font-mono text-foreground">
                            {cve.package || "—"}
                            {cve.installed_version ? `@${cve.installed_version}` : ""}
                          </span>
                          {cve.fixed_version && (
                            <span className="font-mono text-[11px] text-muted-foreground">
                              {translate("agent:reconFixedVersion", {
                                version: cve.fixed_version,
                                defaultValue: "修复版本 {{version}}",
                              })}
                            </span>
                          )}
                        </div>
                        {cve.manifest_path && (
                          <span className="break-all font-mono text-[11px] text-muted-foreground">
                            {cve.manifest_path}
                          </span>
                        )}
                      </div>

                      {cve.reachability_reason && (
                        <p className="pl-3 text-[11px] text-muted-foreground">
                          {cve.reachability_reason}
                        </p>
                      )}

                      {evidenceList.length > 0 && (
                        <div className="ml-3 flex flex-wrap items-center gap-x-2.5 gap-y-1 border-l-2 border-border/60 pl-2.5 font-mono text-[11px] text-foreground/85">
                          <span className="font-sans text-muted-foreground">
                            {translate("agent:stageBaselineScaEvidenceHeading", {
                              defaultValue: "可达性证据",
                            })}
                            :
                          </span>
                          {evidenceList.map((ref, refIdx) => (
                            <span key={`${ref}-${refIdx}`} className="break-all">
                              {ref}
                            </span>
                          ))}
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>

              {(hiddenCvesCount > 0 || (showAllSca && dependencyCves.length > DEFAULT_SCA_ROWS)) && (
                <button
                  type="button"
                  onClick={() => setShowAllSca((prev) => !prev)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
                >
                  <span>
                    {showAllSca
                      ? translate("agent:stageCollapseList", { defaultValue: "收起" })
                      : translate("agent:stageExpandRemaining", {
                          count: hiddenCvesCount,
                          defaultValue: "展开其余 {{count}} 项",
                        })}
                  </span>
                  <ChevronDown
                    className={cn("size-3.5 transition-transform", showAllSca && "rotate-180")}
                  />
                </button>
              )}
            </>
          )}
        </section>
      )}

      {/* Business Logic / IDOR Anomalies */}
      {businessLogicAnomalies.length > 0 && (
        <section
          aria-label={translate("agent:stageBaselineBizLogicTitle", {
            defaultValue: "业务逻辑与越权异常",
          })}
          className="space-y-3 border-t border-border/50 pt-5"
        >
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 className="text-sm font-semibold text-foreground">
              {translate("agent:stageBaselineBizLogicTitle", {
                defaultValue: "业务逻辑与越权异常",
              })}
            </h3>
            <span className="font-mono text-xs tabular-nums text-muted-foreground">
              {translate("agent:stageBaselineBizLogicCount", {
                count: businessLogicTotal,
                defaultValue: "{{count}} 项异常",
              })}
            </span>
          </div>

          <ul className="divide-y divide-border/40 border-y border-border/60 text-xs">
            {visibleAnomalies.map((item, idx) => {
              const sev = (item.severity || "medium").toLowerCase();
              const kind = (item.kind || "").trim().toLowerCase();
              const kindMeta =
                kind === "sibling_missing_authz"
                  ? {
                      label: translate("agent:stageBaselineBizLogicKindSibling", {
                        defaultValue: "同控制器缺失鉴权",
                      }),
                      tone: "text-severity-high",
                    }
                  : kind === "horizontal_idor_candidate"
                    ? {
                        label: translate("agent:stageBaselineBizLogicKindIdor", {
                          defaultValue: "水平越权候选 (IDOR)",
                        }),
                        tone: "text-severity-critical",
                      }
                    : kind === "workflow_guard_missing"
                      ? {
                          label: translate("agent:stageBaselineBizLogicKindWorkflow", {
                            defaultValue: "状态流转守卫缺失",
                          }),
                          tone: "text-warning",
                        }
                      : {
                          label: item.kind || "anomaly",
                          tone: "text-foreground",
                        };

              const peerPct =
                typeof item.peer_protected_ratio === "number" &&
                Number.isFinite(item.peer_protected_ratio)
                  ? Math.max(
                      0,
                      Math.min(
                        100,
                        item.peer_protected_ratio <= 1
                          ? Math.round(item.peer_protected_ratio * 100)
                          : Math.round(item.peer_protected_ratio),
                      ),
                    )
                  : null;
              const loc = item.file_path
                ? typeof item.line === "number" && item.line > 0
                  ? `${item.file_path}:${item.line}`
                  : item.file_path
                : "";

              return (
                <li
                  key={item.anomaly_id || `${kind}-${item.file_path || idx}-${item.line || idx}`}
                  data-anomaly-kind={kind || "unknown"}
                  className="space-y-1 py-2.5 transition-colors hover:bg-surface-hover/40"
                >
                  <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
                    <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1">
                      <span
                        aria-hidden="true"
                        className={cn(
                          "size-1.5 shrink-0 rounded-full",
                          SEVERITY_DOT_CLASS[sev] ?? SEVERITY_DOT_CLASS.medium,
                        )}
                      />
                      <span className={cn("font-medium", kindMeta.tone)}>{kindMeta.label}</span>
                      {(item.method || item.path) && (
                        <span className="break-all font-mono font-semibold text-foreground">
                          {[item.method?.toUpperCase(), item.path].filter(Boolean).join(" ")}
                        </span>
                      )}
                      {peerPct !== null && (
                        <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                          {translate("agent:stageBaselineBizLogicPeerRatio", {
                            pct: peerPct,
                            defaultValue: "同文件受保护 {{pct}}%",
                          })}
                        </span>
                      )}
                      {item.cwe_id && (
                        <span className="font-mono text-[11px] text-muted-foreground">
                          {item.cwe_id}
                        </span>
                      )}
                    </div>
                    {loc && (
                      <span className="break-all font-mono text-[11px] text-muted-foreground">
                        {loc}
                      </span>
                    )}
                  </div>

                  {item.evidence && (
                    <p className="pl-3.5 text-xs leading-relaxed text-muted-foreground">
                      {item.evidence}
                    </p>
                  )}
                </li>
              );
            })}
          </ul>

          {(hiddenAnomaliesCount > 0 ||
            (expandBizLogic && businessLogicAnomalies.length > DEFAULT_BIZLOGIC_ROWS)) && (
            <button
              type="button"
              onClick={() => setExpandBizLogic((prev) => !prev)}
              className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
            >
              <span>
                {expandBizLogic
                  ? translate("agent:stageCollapseList", { defaultValue: "收起" })
                  : translate("agent:stageExpandRemaining", {
                      count: hiddenAnomaliesCount,
                      defaultValue: "展开其余 {{count}} 项",
                    })}
              </span>
              <ChevronDown
                className={cn("size-3.5 transition-transform", expandBizLogic && "rotate-180")}
              />
            </button>
          )}
        </section>
      )}

      {/* v14 Live Confirmation Gate hairline summary */}
      {liveGate && (
        <section
          data-live-confirmation-gate=""
          aria-label={translate("agent:confirmationGateSummaryHeading")}
          className="flex flex-wrap items-baseline justify-between gap-2 border-t border-border/50 pt-4 text-xs"
        >
          <h3 className="font-semibold text-foreground">
            {translate("agent:confirmationGateSummaryHeading")}
          </h3>
          <p className="font-mono text-[11px] tabular-nums text-muted-foreground">
            {translate("agent:confirmationGateCounts", {
              confirmed: liveGate.live_confirmed_count ?? 0,
              review: liveGate.high_critical_needs_review_count ?? 0,
              liveChains: liveGate.live_confirmed_chains_count ?? 0,
              staticChains: liveGate.static_hypothesis_chains_count ?? 0,
            })}
          </p>
        </section>
      )}

      {/* v14 Framework Security Truth Table (masked config facts only — zero raw secrets) */}
      {frameworkTruth && (() => {
        const facts = Array.isArray(frameworkTruth.config_facts) ? frameworkTruth.config_facts : [];
        const rules = Array.isArray(frameworkTruth.filter_rules) ? frameworkTruth.filter_rules : [];
        const sqlSites = Array.isArray(frameworkTruth.sql_binding_sites)
          ? frameworkTruth.sql_binding_sites
          : [];
        const anonPaths = Array.isArray(frameworkTruth.anonymous_paths)
          ? frameworkTruth.anonymous_paths
          : [];
        const frameworks = Array.isArray(frameworkTruth.frameworks) ? frameworkTruth.frameworks : [];
        const detailTotal = facts.length + rules.length + sqlSites.length;

        return (
          <section
            data-v14-framework-truth=""
            aria-label={translate("agent:v14TruthTitle")}
            className="space-y-3 border-t border-border/50 pt-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-1">
                <h3 className="text-sm font-semibold text-foreground">
                  {translate("agent:v14TruthTitle")}
                </h3>
                {frameworks.length > 0 && (
                  <span className="font-mono text-[11px] text-primary">{frameworks.join(" / ")}</span>
                )}
                <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                  {translate("agent:v14TruthSummary", {
                    facts: facts.length,
                    rules: rules.length,
                    interp: truthSqlInterpolatedCount,
                    anon: anonPaths.length,
                  })}
                </span>
              </div>
              {detailTotal > 0 && (
                <button
                  type="button"
                  aria-expanded={expandTruth}
                  onClick={() => setExpandTruth((prev) => !prev)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
                >
                  <span>
                    {expandTruth
                      ? translate("agent:v14CollapseDetails")
                      : translate("agent:v14ExpandDetails", { count: detailTotal })}
                  </span>
                  <ChevronDown
                    className={cn("size-3.5 transition-transform", expandTruth && "rotate-180")}
                  />
                </button>
              )}
            </div>

            {expandTruth && (
              <div className="space-y-4 border-y border-border/60 py-3 text-xs">
                {facts.length > 0 && (
                  <div className="space-y-1.5">
                    <h4 className="text-[11px] font-semibold text-muted-foreground">
                      {translate("agent:v14TruthConfigFacts")}
                    </h4>
                    <ul className="divide-y divide-border/40">
                      {facts.map((fact, idx) => (
                        <li
                          key={`${fact.key}-${fact.file_path || idx}-${idx}`}
                          className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 py-1.5"
                        >
                          <div className="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-0.5 font-mono text-[11px]">
                            <span className="font-medium text-foreground">{fact.key}</span>
                            <span className="break-all text-muted-foreground">
                              {fact.value_masked}
                            </span>
                            {fact.framework && (
                              <span className="text-muted-foreground/80">· {fact.framework}</span>
                            )}
                          </div>
                          {fact.file_path && (
                            <span className="break-all font-mono text-[11px] text-muted-foreground">
                              {fact.line_start ? `${fact.file_path}:${fact.line_start}` : fact.file_path}
                            </span>
                          )}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {rules.length > 0 && (
                  <div className="space-y-1.5 border-t border-border/40 pt-3">
                    <h4 className="text-[11px] font-semibold text-muted-foreground">
                      {translate("agent:v14TruthFilterRules")}
                    </h4>
                    <ul className="divide-y divide-border/40">
                      {rules.map((rule, idx) => (
                        <li
                          key={`${rule.pattern}-${idx}`}
                          className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 py-1.5 font-mono text-[11px]"
                        >
                          <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-0.5">
                            <span className="break-all font-medium text-foreground">{rule.pattern}</span>
                            {rule.expression && (
                              <span className="text-muted-foreground">{rule.expression}</span>
                            )}
                            <span
                              className={cn(
                                "inline-flex items-center gap-1 font-sans",
                                rule.auth_required ? "text-success" : "text-warning",
                              )}
                            >
                              <span
                                aria-hidden="true"
                                className={cn(
                                  "size-1.5 rounded-full",
                                  rule.auth_required ? "bg-success" : "bg-warning",
                                )}
                              />
                              {rule.auth_required
                                ? translate("agent:v14TruthAuthRequired")
                                : translate("agent:v14TruthAuthOpen")}
                            </span>
                          </div>
                          {rule.file_path && (
                            <span className="break-all text-muted-foreground">
                              {rule.line_start ? `${rule.file_path}:${rule.line_start}` : rule.file_path}
                            </span>
                          )}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {sqlSites.length > 0 && (
                  <div className="space-y-1.5 border-t border-border/40 pt-3">
                    <h4 className="text-[11px] font-semibold text-muted-foreground">
                      {translate("agent:v14TruthSqlBindings")}
                    </h4>
                    <ul className="divide-y divide-border/40">
                      {sqlSites.map((site, idx) => {
                        const isInterp =
                          (site.kind || "").toLowerCase().includes("interp") ||
                          (site.snippet || "").includes("${");
                        return (
                          <li
                            key={`${site.file_path}-${site.line_start}-${idx}`}
                            className="space-y-0.5 py-1.5 font-mono text-[11px]"
                          >
                            <div className="flex flex-wrap items-baseline justify-between gap-2">
                              <span className={cn("font-sans font-medium", isInterp ? "text-severity-high" : "text-success")}>
                                {isInterp
                                  ? translate("agent:v14TruthInterpolated")
                                  : translate("agent:v14TruthParameterized")}
                              </span>
                              <span className="break-all text-muted-foreground">
                                {site.file_path}:{site.line_start}
                              </span>
                            </div>
                            {site.snippet && (
                              <p className="overflow-x-auto break-all text-foreground/85">{site.snippet}</p>
                            )}
                          </li>
                        );
                      })}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </section>
        );
      })()}

      {/* v14 Live Multi-Role Authz Matrix */}
      {liveAuthzProbe && (() => {
        const exposed = Array.isArray(liveAuthzProbe.findings) ? liveAuthzProbe.findings : [];
        const guarded = Array.isArray(liveAuthzProbe.guarded_routes)
          ? liveAuthzProbe.guarded_routes
          : [];
        const probedCount =
          liveAuthzProbe.summary?.routes_probed ?? liveAuthzProbe.routes_probed ?? 0;
        const totalRows = exposed.length + guarded.length;

        return (
          <section
            data-v14-live-authz=""
            aria-label={translate("agent:v14AuthzTitle")}
            className="space-y-3 border-t border-border/50 pt-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-1">
                <h3 className="text-sm font-semibold text-foreground">
                  {translate("agent:v14AuthzTitle")}
                </h3>
                <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                  {translate("agent:v14AuthzProbed", { count: probedCount })}
                </span>
                <span aria-hidden="true" className="text-border-strong">·</span>
                <span
                  className={cn(
                    "font-mono text-[11px] tabular-nums",
                    exposed.length > 0 ? "font-semibold text-severity-critical" : "text-muted-foreground",
                  )}
                >
                  {translate("agent:v14AuthzExposed", { count: exposed.length })}
                </span>
                <span aria-hidden="true" className="text-border-strong">·</span>
                <span className="font-mono text-[11px] tabular-nums text-success">
                  {translate("agent:v14AuthzGuarded", { count: guarded.length })}
                </span>
                <span aria-hidden="true" className="text-border-strong">·</span>
                <span className="text-[11px] text-muted-foreground">
                  {liveAuthzProbe.mutations_allowed
                    ? translate("agent:v14AuthzMutationsAllowed")
                    : translate("agent:v14AuthzReadOnly")}
                </span>
              </div>
              {totalRows > 0 && (
                <button
                  type="button"
                  aria-expanded={expandAuthz}
                  onClick={() => setExpandAuthz((prev) => !prev)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
                >
                  <span>
                    {expandAuthz
                      ? translate("agent:v14CollapseDetails")
                      : translate("agent:v14ExpandDetails", { count: totalRows })}
                  </span>
                  <ChevronDown
                    className={cn("size-3.5 transition-transform", expandAuthz && "rotate-180")}
                  />
                </button>
              )}
            </div>

            {exposed.length === 0 && !expandAuthz && (
              <p className="text-xs text-muted-foreground">{translate("agent:v14AuthzNoExposed")}</p>
            )}

            {(exposed.length > 0 || expandAuthz) && (
              <ul className="divide-y divide-border/40 border-y border-border/60 text-xs">
                {(expandAuthz ? [...exposed, ...guarded] : exposed.slice(0, 6)).map((row, idx) => {
                  const meta = authzVerdictLabel(row.verdict);
                  return (
                    <li
                      key={`${row.verdict}-${row.method || "ANY"}-${row.probed_path || row.path || idx}-${idx}`}
                      className="space-y-0.5 py-2"
                    >
                      <div className="flex flex-wrap items-baseline justify-between gap-2">
                        <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-0.5">
                          <span className={cn("inline-flex shrink-0 items-center gap-1.5 font-medium", meta.tone)}>
                            <span aria-hidden="true" className={cn("size-1.5 rounded-full", meta.dot)} />
                            {meta.label}
                          </span>
                          <span className="break-all font-mono font-semibold text-foreground">
                            {[row.method?.toUpperCase(), row.probed_path || row.path].filter(Boolean).join(" ")}
                          </span>
                        </div>
                        {row.file_path && (
                          <span className="break-all font-mono text-[11px] text-muted-foreground">
                            {row.line_start ? `${row.file_path}:${row.line_start}` : row.file_path}
                          </span>
                        )}
                      </div>
                      {row.reason && (
                        <p className="pl-3 text-[11px] text-muted-foreground">{row.reason}</p>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        );
      })()}

      {/* v14 2nd-Order Storage Bridges */}
      {secondOrderBridges && (() => {
        const chains = Array.isArray(secondOrderBridges.second_order_chains)
          ? secondOrderBridges.second_order_chains
          : [];
        const serverOnly = Array.isArray(secondOrderBridges.server_only_storage_facts)
          ? secondOrderBridges.server_only_storage_facts
          : [];
        const total = chains.length + serverOnly.length;

        return (
          <section
            data-v14-second-order=""
            aria-label={translate("agent:v14SecondOrderTitle")}
            className="space-y-3 border-t border-border/50 pt-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-1">
                <h3 className="text-sm font-semibold text-foreground">
                  {translate("agent:v14SecondOrderTitle")}
                </h3>
                <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                  {translate("agent:v14SecondOrderCounts", {
                    chains: chains.length,
                    facts: serverOnly.length,
                  })}
                </span>
              </div>
              {total > 0 && (
                <button
                  type="button"
                  aria-expanded={expandSecondOrder}
                  onClick={() => setExpandSecondOrder((prev) => !prev)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
                >
                  <span>
                    {expandSecondOrder
                      ? translate("agent:v14CollapseDetails")
                      : translate("agent:v14ExpandDetails", { count: total })}
                  </span>
                  <ChevronDown
                    className={cn("size-3.5 transition-transform", expandSecondOrder && "rotate-180")}
                  />
                </button>
              )}
            </div>

            {expandSecondOrder && (
              <div className="grid grid-cols-1 gap-4 border-y border-border/60 py-3 text-xs lg:grid-cols-2">
                <div className="min-w-0 space-y-2">
                  <h4 className="text-[11px] font-semibold text-severity-high">
                    {translate("agent:v14SecondOrderChainsHeading")} ({chains.length})
                  </h4>
                  <ul className="divide-y divide-border/40">
                    {chains.map((chain, idx) => (
                      <li key={chain.chain_id || `${chain.target_name || "chain"}-${idx}`} className="space-y-0.5 py-1.5">
                        <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                          <span className="font-mono font-semibold text-foreground">
                            {chain.target_name || "—"}
                          </span>
                          {chain.read_sink?.sink_kind && (
                            <span className="font-mono text-[11px] text-severity-high">
                              → {chain.read_sink.sink_kind}
                            </span>
                          )}
                          {chain.read_sink?.cwe_id && (
                            <span className="font-mono text-[11px] text-muted-foreground">
                              {chain.read_sink.cwe_id}
                            </span>
                          )}
                        </div>
                        <p className="break-all font-mono text-[11px] text-muted-foreground">
                          {chain.write_site?.file_path}:{chain.write_site?.line_start ?? 0} →{" "}
                          {chain.read_sink?.file_path}:{chain.read_sink?.line_start ?? 0}
                        </p>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="min-w-0 space-y-2 lg:border-l lg:border-border/50 lg:pl-4">
                  <h4 className="text-[11px] font-semibold text-success">
                    {translate("agent:v14SecondOrderServerOnlyHeading")} ({serverOnly.length})
                  </h4>
                  <ul className="divide-y divide-border/40">
                    {serverOnly.map((fact, idx) => (
                      <li key={`${fact.target_name || "fact"}-${idx}`} className="space-y-0.5 py-1.5">
                        <span className="font-mono font-medium text-foreground">
                          {fact.target_name || "—"}
                        </span>
                        {fact.reason && (
                          <p className="text-[11px] text-muted-foreground">{fact.reason}</p>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            )}
          </section>
        );
      })()}

      {/* v14 Gadget Reachability Matrix */}
      {gadgetReachability && (() => {
        const gadgets = Array.isArray(gadgetReachability.gadgets) ? gadgetReachability.gadgets : [];
        const reachableCount =
          gadgetReachability.summary?.gadget_chain_reachable ??
          gadgets.filter((g) => g.classification === "gadget_chain_reachable").length;
        const sinkOnlyCount =
          gadgetReachability.summary?.sink_without_known_gadget ??
          gadgets.filter((g) => g.classification === "sink_without_known_gadget").length;
        const unusedCount =
          gadgetReachability.summary?.unused_transitive_dep ??
          gadgets.filter((g) => g.classification === "unused_transitive_dep").length;

        return (
          <section
            data-v14-gadgets=""
            aria-label={translate("agent:v14GadgetTitle")}
            className="space-y-3 border-t border-border/50 pt-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-1">
                <h3 className="text-sm font-semibold text-foreground">
                  {translate("agent:v14GadgetTitle")}
                </h3>
                <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                  {translate("agent:v14GadgetCounts", {
                    reachable: reachableCount,
                    sinkOnly: sinkOnlyCount,
                    unused: unusedCount,
                  })}
                </span>
              </div>
              <button
                type="button"
                aria-expanded={expandGadgets}
                onClick={() => setExpandGadgets((prev) => !prev)}
                className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
              >
                <span>
                  {expandGadgets
                    ? translate("agent:v14CollapseDetails")
                    : translate("agent:v14ExpandDetails", { count: gadgets.length })}
                </span>
                <ChevronDown
                  className={cn("size-3.5 transition-transform", expandGadgets && "rotate-180")}
                />
              </button>
            </div>

            {expandGadgets && (
              <ul className="divide-y divide-border/40 border-y border-border/60 text-xs">
                {gadgets.map((g, idx) => {
                  const isReachable = g.classification === "gadget_chain_reachable";
                  const isSinkOnly = g.classification === "sink_without_known_gadget";
                  return (
                    <li key={g.gadget_id || `${g.package || "g"}-${idx}`} className="space-y-0.5 py-2">
                      <div className="flex flex-wrap items-baseline justify-between gap-2">
                        <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-0.5">
                          <span
                            className={cn(
                              "inline-flex shrink-0 items-center gap-1.5 font-medium",
                              isReachable
                                ? "text-severity-critical"
                                : isSinkOnly
                                  ? "text-warning"
                                  : "text-muted-foreground",
                            )}
                          >
                            <span
                              aria-hidden="true"
                              className={cn(
                                "size-1.5 rounded-full",
                                isReachable
                                  ? "bg-severity-critical"
                                  : isSinkOnly
                                    ? "bg-warning"
                                    : "bg-muted-foreground/45",
                              )}
                            />
                            {isReachable
                              ? translate("agent:v14GadgetReachable")
                              : isSinkOnly
                                ? translate("agent:v14GadgetSinkOnly")
                                : translate("agent:v14GadgetUnused")}
                          </span>
                          <span className="break-all font-mono font-semibold text-foreground">
                            {g.package ? `${g.package}${g.version ? `@${g.version}` : ""}` : g.sink_family || "—"}
                          </span>
                          {g.ecosystem && (
                            <span className="font-mono text-[11px] text-muted-foreground">
                              {g.ecosystem}
                            </span>
                          )}
                          {g.entrypoint_reachable && (
                            <span className="text-[11px] font-medium text-severity-high">
                              {translate("agent:v14GadgetEntryReachable")}
                            </span>
                          )}
                        </div>
                        {g.cwe_id && (
                          <span className="font-mono text-[11px] text-muted-foreground">{g.cwe_id}</span>
                        )}
                      </div>
                      {g.reason && (
                        <p className="pl-3 text-[11px] text-muted-foreground">{g.reason}</p>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        );
      })()}

      {/* v14 Fullstack Authz & DOM-XSS Gaps */}
      {fullstackGaps && (() => {
        const authzGaps = Array.isArray(fullstackGaps.frontend_only_authz_gaps)
          ? fullstackGaps.frontend_only_authz_gaps
          : [];
        const domXss = Array.isArray(fullstackGaps.stored_dom_xss_candidates)
          ? fullstackGaps.stored_dom_xss_candidates
          : [];
        const clientSinks = Array.isArray(fullstackGaps.client_sinks)
          ? fullstackGaps.client_sinks
          : [];
        const combined = [
          ...authzGaps.map((g) => ({ label: translate("agent:v14FullstackAuthzGap"), item: g })),
          ...domXss.map((g) => ({ label: translate("agent:v14FullstackStoredXss"), item: g })),
          ...clientSinks.map((g) => ({ label: translate("agent:v14FullstackClientSink"), item: g })),
        ];

        return (
          <section
            data-v14-fullstack-gaps=""
            aria-label={translate("agent:v14FullstackTitle")}
            className="space-y-3 border-t border-border/50 pt-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-1">
                <h3 className="text-sm font-semibold text-foreground">
                  {translate("agent:v14FullstackTitle")}
                </h3>
                <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                  {translate("agent:v14FullstackCounts", {
                    authz: authzGaps.length,
                    xss: domXss.length,
                    sinks: clientSinks.length,
                  })}
                </span>
              </div>
              <button
                type="button"
                aria-expanded={expandFullstack}
                onClick={() => setExpandFullstack((prev) => !prev)}
                className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
              >
                <span>
                  {expandFullstack
                    ? translate("agent:v14CollapseDetails")
                    : translate("agent:v14ExpandDetails", { count: combined.length })}
                </span>
                <ChevronDown
                  className={cn("size-3.5 transition-transform", expandFullstack && "rotate-180")}
                />
              </button>
            </div>

            {expandFullstack && (
              <ul className="divide-y divide-border/40 border-y border-border/60 text-xs">
                {combined.map(({ label, item }, idx) => {
                  const sev = (item.severity || "medium").toLowerCase();
                  const target =
                    [item.method?.toUpperCase(), item.backend_path || item.frontend_path]
                      .filter(Boolean)
                      .join(" ") ||
                    item.sink_type ||
                    item.kind ||
                    "—";
                  const loc =
                    item.frontend_file || item.backend_file || item.file_path
                      ? `${item.frontend_file || item.backend_file || item.file_path}${item.line_start ? `:${item.line_start}` : ""}`
                      : "";
                  return (
                    <li key={`${label}-${target}-${idx}`} className="space-y-0.5 py-2">
                      <div className="flex flex-wrap items-baseline justify-between gap-2">
                        <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-0.5">
                          <span
                            aria-hidden="true"
                            className={cn(
                              "size-1.5 shrink-0 rounded-full",
                              SEVERITY_DOT_CLASS[sev] ?? SEVERITY_DOT_CLASS.medium,
                            )}
                          />
                          <span className="font-medium text-foreground">{label}</span>
                          <span className="break-all font-mono text-primary">{target}</span>
                          {item.sink_type && item.sink_type !== target && (
                            <span className="font-mono text-[11px] text-severity-high">
                              {item.sink_type}
                            </span>
                          )}
                          {item.cwe_id && (
                            <span className="font-mono text-[11px] text-muted-foreground">
                              {item.cwe_id}
                            </span>
                          )}
                        </div>
                        {loc && (
                          <span className="break-all font-mono text-[11px] text-muted-foreground">
                            {loc}
                          </span>
                        )}
                      </div>
                      {item.reason && (
                        <p className="pl-3.5 text-[11px] text-muted-foreground">{item.reason}</p>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        );
      })()}
    </div>
  );
}
