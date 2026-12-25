import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { ArrowUpRight, Check, ChevronDown } from "lucide-react";
import type { AgentTask, AuditSastSignal, AuditSlice } from "@/shared/api/agentTasks";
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

interface ReconModelLike {
  languages?: string[];
  frameworks?: string[];
  summary?: {
    files_indexed?: number;
    entrypoints_count?: number;
    routes_count?: number;
    offline_hits_count?: number;
    candidate_paths_count?: number;
  };
  offline_hits?: ReconOfflineHitLike[];
  route_anomalies?: Array<{ file_path?: string }>;
  candidate_paths?: Array<{ file_path?: string; sink_file?: string; pattern_id?: string }>;
}

function asScanBreakdown(value: unknown): ScanBreakdownLike | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as ScanBreakdownLike;
}

function asReconModel(value: unknown): ReconModelLike | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as ReconModelLike;
}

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

  const visibleRules = expandRules ? signalRules : signalRules.slice(0, DEFAULT_RULE_ROWS);
  const hiddenRulesCount = Math.max(0, signalRules.length - visibleRules.length);

  const visibleOps = expandOps ? dangerousOps : dangerousOps.slice(0, DEFAULT_BAR_ROWS);
  const hiddenOpsCount = Math.max(0, dangerousOps.length - visibleOps.length);
  const maxOpCount = dangerousOps[0]?.count || 1;

  const visibleDirs = expandDirs ? entrypointDirs : entrypointDirs.slice(0, DEFAULT_BAR_ROWS);
  const hiddenDirsCount = Math.max(0, entrypointDirs.length - visibleDirs.length);
  const maxDirCount = entrypointDirs[0]?.count || 1;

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
    </div>
  );
}
