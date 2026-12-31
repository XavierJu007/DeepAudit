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
import { AuthzAndSecondOrderSection } from "./stage-baseline/AuthzAndSecondOrderSection";
import { BusinessLogicAndFrameworkSection } from "./stage-baseline/BusinessLogicAndFrameworkSection";
import { GadgetAndFullstackSection } from "./stage-baseline/GadgetAndFullstackSection";
import {
  asBusinessLogicAnomalies,
  asDependencyCves,
  asObjectRecord,
  asPoisoningAlerts,
  asReconModel,
  asScanBreakdown,
  DEFAULT_BAR_ROWS,
  DEFAULT_BIZLOGIC_ROWS,
  DEFAULT_POISONING_ROWS,
  DEFAULT_RULE_ROWS,
  DEFAULT_SCA_ROWS,
  dirOfPath,
  looksLikeSourceFilePath,
  normalizeReachability,
  REACHABILITY_RANK,
  readSummaryCount,
  SEVERITY_DOT_CLASS,
  SEVERITY_RANK,
  SEVERITY_TEXT_CLASS,
  type BusinessLogicAnomalyLike,
  type DependencyCveLike,
  type PoisoningAlertLike,
  type ScanBreakdownDangerousOp,
  type ScanBreakdownEntryDir,
  type ScanBreakdownSignalRule,
} from "./stage-baseline/helpers";
import { IncrementalIndexStrip } from "./stage-baseline/IncrementalIndexStrip";
import { ReachableScaSection } from "./stage-baseline/ReachableScaSection";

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
      <IncrementalIndexStrip repoStats={task.repo_stats} />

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


      <ReachableScaSection
        scaSummary={scaSummary}
        dependencyCves={dependencyCves}
        visibleCves={visibleCves}
        hiddenCvesCount={hiddenCvesCount}
        expandScaList={expandScaList}
        setExpandScaList={setExpandScaList}
        showAllSca={showAllSca}
        setShowAllSca={setShowAllSca}
      />

      <BusinessLogicAndFrameworkSection
        businessLogicAnomalies={businessLogicAnomalies}
        businessLogicTotal={businessLogicTotal}
        visibleAnomalies={visibleAnomalies}
        hiddenAnomaliesCount={hiddenAnomaliesCount}
        expandBizLogic={expandBizLogic}
        setExpandBizLogic={setExpandBizLogic}
        liveGate={liveGate}
        frameworkTruth={frameworkTruth}
        truthSqlInterpolatedCount={truthSqlInterpolatedCount}
        expandTruth={expandTruth}
        setExpandTruth={setExpandTruth}
      />

      <AuthzAndSecondOrderSection
        liveAuthzProbe={liveAuthzProbe}
        expandAuthz={expandAuthz}
        setExpandAuthz={setExpandAuthz}
        authzVerdictLabel={authzVerdictLabel}
        secondOrderBridges={secondOrderBridges}
        expandSecondOrder={expandSecondOrder}
        setExpandSecondOrder={setExpandSecondOrder}
      />

      <GadgetAndFullstackSection
        gadgetReachability={gadgetReachability}
        expandGadgets={expandGadgets}
        setExpandGadgets={setExpandGadgets}
        fullstackGaps={fullstackGaps}
        expandFullstack={expandFullstack}
        setExpandFullstack={setExpandFullstack}
      />
    </div>
  );
}
