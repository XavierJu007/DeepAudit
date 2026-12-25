import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { ArrowUpRight, ChevronDown, Info, ShieldCheck } from "lucide-react";
import type { AgentTask, AuditBlackboardNote, AuditSlice } from "@/shared/api/agentTasks";
import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";
import { cn } from "@/shared/utils/utils";
import { formatTitle } from "../utils";
import { locationLabel, statusLabels } from "../workbench";
import { Empty } from "./WorkbenchUI";

interface ProjectMapModule {
  name: string;
  files_count?: number;
  entrypoints_count?: number;
}

interface ProjectMapRole {
  role: string;
  summary: string;
  evidence_refs?: string[];
}

interface ProjectMapTrustBoundary {
  title: string;
  detail: string;
  file_path?: string | null;
  line?: number | null;
}

interface ProjectMapAsset {
  label: string;
  detail: string;
  evidence_refs?: string[];
}

interface ProjectMapSecurityControl {
  name: string;
  category?: string;
  scope?: string;
  file_path?: string | null;
  line?: number | null;
  status?: string;
}

interface ProjectSecurityMapLike {
  source?: string;
  system_overview?: string;
  modules?: ProjectMapModule[];
  roles_and_identities?: ProjectMapRole[];
  trust_boundaries?: ProjectMapTrustBoundary[];
  crown_jewels?: {
    data_and_storage?: ProjectMapAsset[];
    credentials_and_secrets?: ProjectMapAsset[];
  };
  security_controls?: ProjectMapSecurityControl[];
}

interface EntrypointReconciliationLike {
  scanned_count?: number;
  added_from_code?: number;
  removed_non_entrypoints?: number;
  final_audit_count?: number;
  added_items?: string[];
  removed_items?: string[];
}

interface ReconFallbackLike {
  languages?: string[];
  frameworks?: string[];
  summary?: {
    files_indexed?: number;
    entrypoints_count?: number;
    routes_count?: number;
  };
  route_anomalies?: Array<{
    method?: string;
    path?: string;
    file_path?: string;
    line?: number;
    guard_status?: string;
    anomaly_reason?: string;
  }>;
  defenses?: Array<{
    name?: string;
    category?: string;
    scope?: string;
    file_path?: string;
    line?: number;
  }>;
  baseline_project_map?: ProjectSecurityMapLike;
}

function asObject(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

function asProjectMap(value: unknown): ProjectSecurityMapLike | null {
  const obj = asObject(value);
  return obj ? (obj as ProjectSecurityMapLike) : null;
}

function asReconciliation(value: unknown): EntrypointReconciliationLike | null {
  const obj = asObject(value);
  return obj ? (obj as EntrypointReconciliationLike) : null;
}

function asReconFallback(value: unknown): ReconFallbackLike | null {
  const obj = asObject(value);
  return obj ? (obj as ReconFallbackLike) : null;
}

function asStringList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string" && item.trim().length > 0);
}

const PRIORITY_RANK: Record<string, number> = { P0: 0, P1: 1, P2: 2, P3: 3 };
const DEFAULT_SLICE_LIMIT = 8;

function priorityTextClass(priority: string): string {
  switch (priority.toUpperCase()) {
    case "P0":
      return "text-severity-critical";
    case "P1":
      return "text-severity-high";
    case "P2":
      return "text-severity-medium";
    default:
      return "text-muted-foreground";
  }
}

function controlStatusTone(status?: string): { dot: string; text: string } {
  const norm = (status ?? "").toLowerCase();
  if (norm.includes("bypass") || norm.includes("weak") || norm.includes("missing") || norm.includes("fail")) {
    return { dot: "bg-severity-critical", text: "text-severity-critical" };
  }
  if (norm.includes("partial") || norm.includes("warn") || norm.includes("review")) {
    return { dot: "bg-warning", text: "text-warning" };
  }
  if (norm.includes("active") || norm.includes("verified") || norm.includes("enforced") || norm.includes("ok") || norm.includes("pass")) {
    return { dot: "bg-success", text: "text-success" };
  }
  return { dot: "bg-muted-foreground/60", text: "text-muted-foreground" };
}

function parseFileLineRef(raw: string): SourceLocationTarget | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const match = trimmed.match(/^(.+?):(\d+)(?:-(\d+))?$/);
  if (match) {
    const filePath = match[1].trim();
    const lineStart = Number.parseInt(match[2], 10);
    const lineEnd = match[3] ? Number.parseInt(match[3], 10) : lineStart;
    if (filePath && Number.isFinite(lineStart) && lineStart > 0) {
      return {
        filePath,
        lineStart,
        lineEnd: Number.isFinite(lineEnd) && lineEnd >= lineStart ? lineEnd : lineStart,
      };
    }
  }
  if (trimmed.includes("/") && !/\s/.test(trimmed)) {
    return { filePath: trimmed };
  }
  return null;
}

function SourceRefLink({
  label,
  target,
  onOpenSource,
  className,
}: {
  label: string;
  target: SourceLocationTarget | null;
  onOpenSource?: (loc: SourceLocationTarget) => void;
  className?: string;
}) {
  const { t: translate } = useTranslation();
  if (!label) return null;
  if (!onOpenSource || !target) {
    return (
      <span className={cn("break-all font-mono text-[11px] text-muted-foreground", className)}>
        {label}
      </span>
    );
  }
  return (
    <button
      type="button"
      onClick={() => onOpenSource(target)}
      title={translate("agent:sourceDrawerOpenFile", {
        location: label,
        defaultValue: "查看源码 {{location}}",
      })}
      className={cn(
        "break-all text-left font-mono text-[11px] text-primary/90 underline-offset-2 transition-colors hover:text-primary hover:underline",
        className,
      )}
    >
      {label}
    </button>
  );
}

function EvidenceRefList({
  refs,
  onOpenSource,
}: {
  refs: string[];
  onOpenSource?: (loc: SourceLocationTarget) => void;
}) {
  if (refs.length === 0) return null;
  if (!onOpenSource) {
    return (
      <span className="break-all font-mono text-[11px] text-muted-foreground">
        {refs.join(" · ")}
      </span>
    );
  }
  return (
    <span className="flex flex-wrap items-baseline gap-x-1.5 gap-y-0.5 font-mono text-[11px]">
      {refs.map((ref, idx) => (
        <span key={`${ref}-${idx}`} className="inline-flex items-baseline gap-1.5">
          {idx > 0 && (
            <span aria-hidden="true" className="text-muted-foreground/60">
              ·
            </span>
          )}
          <SourceRefLink
            label={ref}
            target={parseFileLineRef(ref)}
            onOpenSource={onOpenSource}
          />
        </span>
      ))}
    </span>
  );
}

export interface StageArchitectViewProps {
  task: AgentTask;
  slices: AuditSlice[] | null;
  notes: AuditBlackboardNote[] | null;
  onSelectSlice?: (sliceId: string) => void;
  onOpenSource?: (loc: SourceLocationTarget) => void;
}

export function StageArchitectView({
  task,
  slices,
  notes,
  onSelectSlice,
  onOpenSource,
}: StageArchitectViewProps) {
  const { t: translate } = useTranslation();
  const [expandSlices, setExpandSlices] = useState(false);

  const reconModel = useMemo(
    () =>
      asReconFallback(task.repo_stats?.recon_model) ??
      asReconFallback(task.attack_surface_summary?.recon_model),
    [task.repo_stats, task.attack_surface_summary],
  );

  const rawProjectMap = useMemo(
    () =>
      asProjectMap(task.repo_stats?.project_map) ??
      asProjectMap(reconModel?.baseline_project_map),
    [task.repo_stats, reconModel?.baseline_project_map],
  );

  const rawReconciliation = useMemo(
    () => asReconciliation(task.repo_stats?.entrypoint_reconciliation),
    [task.repo_stats],
  );

  const highRiskFlows = useMemo(
    () => asStringList(task.repo_stats?.high_risk_flows),
    [task.repo_stats],
  );

  // Slices ordered by priority for planning view
  const orderedSlices = useMemo(() => {
    const list = [...(slices ?? [])];
    return list.sort((a, b) => {
      const pa = PRIORITY_RANK[a.priority.toUpperCase()] ?? 9;
      const pb = PRIORITY_RANK[b.priority.toUpperCase()] ?? 9;
      if (pa !== pb) return pa - pb;
      return (a.title || a.slice_key).localeCompare(b.title || b.slice_key);
    });
  }, [slices]);

  // Entrypoint reconciliation with historical fallback
  const reconciliation = useMemo(() => {
    const scanBreakdown = asObject(task.repo_stats?.scan_breakdown);
    const scannedFromBreakdown =
      typeof scanBreakdown?.entrypoints_total === "number" ? scanBreakdown.entrypoints_total : null;
    const scannedFromRecon =
      typeof reconModel?.summary?.entrypoints_count === "number"
        ? reconModel.summary.entrypoints_count
        : null;
    const entryNotesCount = (notes ?? []).filter((n) => n.note_type === "entrypoint").length;

    const sliceEntrypoints = new Set<string>();
    for (const s of slices ?? []) {
      for (const ep of s.entry_points ?? []) {
        if (ep.trim()) sliceEntrypoints.add(ep.trim());
      }
    }

    const scanned =
      typeof rawReconciliation?.scanned_count === "number"
        ? rawReconciliation.scanned_count
        : scannedFromBreakdown ??
          scannedFromRecon ??
          (entryNotesCount > 0 ? entryNotesCount : null) ??
          sliceEntrypoints.size;

    const hasExplicitReconcile = rawReconciliation != null;
    const finalCount =
      typeof rawReconciliation?.final_audit_count === "number"
        ? rawReconciliation.final_audit_count
        : sliceEntrypoints.size > 0
          ? sliceEntrypoints.size
          : scanned;

    const added =
      typeof rawReconciliation?.added_from_code === "number"
        ? rawReconciliation.added_from_code
        : hasExplicitReconcile
          ? 0
          : sliceEntrypoints.size > 0
            ? Math.max(0, finalCount - scanned)
            : 0;

    const removed =
      typeof rawReconciliation?.removed_non_entrypoints === "number"
        ? rawReconciliation.removed_non_entrypoints
        : hasExplicitReconcile
          ? 0
          : sliceEntrypoints.size > 0
            ? Math.max(0, scanned - finalCount)
            : 0;

    return {
      scannedCount: scanned,
      addedFromCode: added,
      removedNonEntrypoints: removed,
      finalAuditCount: finalCount,
      addedItems: asStringList(rawReconciliation?.added_items),
      removedItems: asStringList(rawReconciliation?.removed_items),
    };
  }, [rawReconciliation, task.repo_stats, reconModel?.summary?.entrypoints_count, notes, slices]);

  // Project Security Map sections with historical fallback
  const modules = useMemo<ProjectMapModule[]>(() => {
    const raw = rawProjectMap?.modules;
    if (!Array.isArray(raw)) return [];
    return raw.filter((item): item is ProjectMapModule => typeof item?.name === "string" && item.name.trim().length > 0);
  }, [rawProjectMap?.modules]);

  const roles = useMemo<ProjectMapRole[]>(() => {
    const raw = rawProjectMap?.roles_and_identities;
    if (!Array.isArray(raw)) return [];
    return raw.filter((item): item is ProjectMapRole => typeof item?.role === "string" && item.role.trim().length > 0);
  }, [rawProjectMap?.roles_and_identities]);

  const trustBoundaries = useMemo<ProjectMapTrustBoundary[]>(() => {
    const raw = rawProjectMap?.trust_boundaries;
    if (Array.isArray(raw) && raw.length > 0) {
      return raw.filter(
        (item): item is ProjectMapTrustBoundary =>
          typeof item?.title === "string" && item.title.trim().length > 0,
      );
    }
    // Historical fallback from Phase 0 route anomalies
    const anomalies = reconModel?.route_anomalies ?? [];
    return anomalies
      .filter((item) => item.path || item.anomaly_reason)
      .map((item) => ({
        title: `${item.method || "ANY"} ${item.path || "—"}`.trim(),
        detail: [item.guard_status, item.anomaly_reason].filter(Boolean).join(" · "),
        file_path: item.file_path ?? null,
        line: typeof item.line === "number" ? item.line : null,
      }));
  }, [rawProjectMap?.trust_boundaries, reconModel?.route_anomalies]);

  const crownJewels = useMemo(() => {
    const cj = rawProjectMap?.crown_jewels;
    const dataAndStorage = Array.isArray(cj?.data_and_storage)
      ? cj.data_and_storage.filter(
          (item): item is ProjectMapAsset => typeof item?.label === "string" && item.label.trim().length > 0,
        )
      : [];
    const credentialsAndSecrets = Array.isArray(cj?.credentials_and_secrets)
      ? cj.credentials_and_secrets.filter(
          (item): item is ProjectMapAsset => typeof item?.label === "string" && item.label.trim().length > 0,
        )
      : [];
    return { dataAndStorage, credentialsAndSecrets };
  }, [rawProjectMap?.crown_jewels]);

  const securityControls = useMemo<ProjectMapSecurityControl[]>(() => {
    const raw = rawProjectMap?.security_controls;
    if (Array.isArray(raw) && raw.length > 0) {
      return raw.filter(
        (item): item is ProjectMapSecurityControl =>
          typeof item?.name === "string" && item.name.trim().length > 0,
      );
    }
    const derived: ProjectMapSecurityControl[] = [];
    const seen = new Set<string>();
    for (const note of notes ?? []) {
      if (note.note_type !== "defense_primitive") continue;
      const p = note.payload ?? {};
      const name = String(p.name ?? note.note_key ?? "").trim();
      if (!name || seen.has(name)) continue;
      seen.add(name);
      derived.push({
        name,
        category: typeof p.category === "string" ? p.category : undefined,
        scope: typeof p.scope === "string" ? p.scope : undefined,
        file_path: typeof p.file_path === "string" ? p.file_path : null,
        line: typeof p.line === "number" ? p.line : typeof p.line_start === "number" ? p.line_start : null,
        status: typeof p.status === "string" ? p.status : undefined,
      });
    }
    for (const def of reconModel?.defenses ?? []) {
      const name = (def.name ?? "").trim();
      if (!name || seen.has(name)) continue;
      seen.add(name);
      derived.push({
        name,
        category: def.category,
        scope: def.scope,
        file_path: def.file_path ?? null,
        line: typeof def.line === "number" ? def.line : null,
      });
    }
    return derived;
  }, [rawProjectMap?.security_controls, notes, reconModel?.defenses]);

  const systemOverview = useMemo(() => {
    if (typeof rawProjectMap?.system_overview === "string" && rawProjectMap.system_overview.trim()) {
      return rawProjectMap.system_overview.trim();
    }
    const langs = asStringList(reconModel?.languages);
    const fws = asStringList(reconModel?.frameworks);
    const stack = [...langs, ...fws];
    if (stack.length > 0 || task.total_files > 0) {
      const parts: string[] = [];
      if (stack.length > 0) parts.push(stack.join(" / "));
      if (task.total_files > 0) {
        parts.push(
          translate("agent:stageBaselineFilesScanned", {
            count: task.total_files,
            defaultValue: "扫了 {{count}} 个文件",
          }),
        );
      }
      if (orderedSlices.length > 0) {
        parts.push(
          `${orderedSlices.length} ${translate("agent:slices", { defaultValue: "切片" })}`,
        );
      }
      return parts.join(" · ");
    }
    return "";
  }, [rawProjectMap?.system_overview, reconModel?.languages, reconModel?.frameworks, task.total_files, orderedSlices.length, translate]);

  const mapSource = rawProjectMap?.source === "architect" ? "architect" : "phase0_static";
  const flowsSummaryCount = highRiskFlows.length || orderedSlices.length;
  const hasAnyMapSection = Boolean(
    systemOverview ||
      modules.length > 0 ||
      roles.length > 0 ||
      trustBoundaries.length > 0 ||
      crownJewels.dataAndStorage.length > 0 ||
      crownJewels.credentialsAndSecrets.length > 0 ||
      securityControls.length > 0,
  );

  const visibleSlices = expandSlices ? orderedSlices : orderedSlices.slice(0, DEFAULT_SLICE_LIMIT);
  const hiddenSlicesCount = Math.max(0, orderedSlices.length - visibleSlices.length);

  return (
    <div className="space-y-6">
      {/* Quick profile notice */}
      {task.audit_profile === "quick" && (
        <div
          role="status"
          className="flex items-start gap-2 border-l-2 border-border-strong bg-surface-sunken/70 px-3 py-2 text-xs text-muted-foreground"
        >
          <Info className="mt-0.5 size-3.5 shrink-0 text-primary" />
          <span>
            {translate("agent:stageArchitectQuickNotice", {
              defaultValue:
                "快审模式已跳过独立架构建模，以下展示 Phase 0 静态侦察生成的安全地图。",
            })}
          </span>
        </div>
      )}

      {/* Top editorial summary line */}
      <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-border/50 pb-3">
        <p className="text-sm text-foreground">
          {translate("agent:stageArchitectSummary", {
            entrypoints: reconciliation.finalAuditCount,
            flows: flowsSummaryCount,
            controls: securityControls.length,
            defaultValue:
              "要审 {{entrypoints}} 个入口 · {{flows}} 条高风险流程 · {{controls}} 个防御原语",
          })}
        </p>
        <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-muted-foreground">
          <span
            aria-hidden="true"
            className={cn(
              "size-1.5 rounded-full",
              mapSource === "architect" ? "bg-primary" : "bg-muted-foreground/60",
            )}
          />
          {mapSource === "architect"
            ? translate("agent:stageArchitectSourceArchitect", { defaultValue: "架构师建模" })
            : translate("agent:stageArchitectSourcePhase0", { defaultValue: "Phase 0 静态基线" })}
        </span>
      </div>

      {/* Upper side-by-side: Entrypoint Reconciliation + High-Risk Flows / Slice Plan */}
      <div className="grid grid-cols-1 gap-8 border-b border-border/50 pb-6 lg:grid-cols-12">
        {/* Entrypoint Reconciliation Ledger */}
        <section className="space-y-3 lg:col-span-5">
          <h3 className="text-sm font-semibold text-foreground">
            {translate("agent:stageArchitectReconcileTitle", { defaultValue: "入口对账" })}
          </h3>

          <dl className="divide-y divide-border/40 border-y border-border/60 text-xs">
            <div className="flex items-baseline justify-between gap-3 py-2.5">
              <dt className="text-muted-foreground">
                {translate("agent:stageArchitectReconcileScanned", { defaultValue: "扫描抽到" })}
              </dt>
              <dd className="font-mono text-sm tabular-nums text-foreground">
                {reconciliation.scannedCount}
              </dd>
            </div>
            <div className="flex items-baseline justify-between gap-3 py-2.5">
              <dt className="text-muted-foreground">
                {translate("agent:stageArchitectReconcileAdded", { defaultValue: "读代码补上" })}
              </dt>
              <dd
                className={cn(
                  "font-mono text-sm tabular-nums",
                  reconciliation.addedFromCode > 0 ? "text-success" : "text-muted-foreground",
                )}
              >
                +{reconciliation.addedFromCode}
              </dd>
            </div>
            <div className="flex items-baseline justify-between gap-3 py-2.5">
              <dt className="text-muted-foreground">
                {translate("agent:stageArchitectReconcileRemoved", { defaultValue: "排除非入口" })}
              </dt>
              <dd className="font-mono text-sm tabular-nums text-muted-foreground">
                -{reconciliation.removedNonEntrypoints}
              </dd>
            </div>
            <div className="flex items-baseline justify-between gap-3 py-3">
              <dt className="font-semibold text-foreground">
                {translate("agent:stageArchitectReconcileFinal", { defaultValue: "要审入口" })}
              </dt>
              <dd className="font-mono text-base font-semibold tabular-nums text-primary">
                {reconciliation.finalAuditCount}
              </dd>
            </div>
          </dl>

          {reconciliation.addedItems.length > 0 && (
            <details className="text-xs">
              <summary className="cursor-pointer font-medium text-success hover:underline">
                {translate("agent:stageArchitectAddedItems", {
                  count: reconciliation.addedItems.length,
                  defaultValue: "新增入口明细 ({{count}})",
                })}
              </summary>
              <ul className="mt-2 space-y-1 border-l border-success/40 pl-3 font-mono text-[11px] text-foreground/90">
                {reconciliation.addedItems.map((item, idx) => (
                  <li key={`${item}-${idx}`} className="break-all">
                    + {item}
                  </li>
                ))}
              </ul>
            </details>
          )}

          {reconciliation.removedItems.length > 0 && (
            <details className="text-xs">
              <summary className="cursor-pointer font-medium text-muted-foreground hover:text-foreground">
                {translate("agent:stageArchitectRemovedItems", {
                  count: reconciliation.removedItems.length,
                  defaultValue: "排除项明细 ({{count}})",
                })}
              </summary>
              <ul className="mt-2 space-y-1 border-l border-border pl-3 font-mono text-[11px] text-muted-foreground">
                {reconciliation.removedItems.map((item, idx) => (
                  <li key={`${item}-${idx}`} className="break-all">
                    - {item}
                  </li>
                ))}
              </ul>
            </details>
          )}
        </section>

        {/* High-Risk Flows & Priority Slice Plan */}
        <section className="space-y-4 lg:col-span-7">
          <h3 className="text-sm font-semibold text-foreground">
            {translate("agent:stageArchitectFlowsTitle", { defaultValue: "高风险流程与切片规划" })}
          </h3>

          {highRiskFlows.length === 0 && orderedSlices.length === 0 ? (
            <p className="border-y border-border/50 py-6 text-center text-xs text-muted-foreground">
              {translate("agent:stageArchitectNoFlows", {
                defaultValue: "暂未生成高风险流程与切片规划。",
              })}
            </p>
          ) : (
            <div className="space-y-4">
              {highRiskFlows.length > 0 && (
                <ol className="divide-y divide-border/40 border-y border-border/60 text-xs">
                  {highRiskFlows.map((flow, idx) => (
                    <li key={`${flow}-${idx}`} className="flex items-baseline gap-3 py-2.5">
                      <span className="w-6 shrink-0 font-mono text-[11px] tabular-nums text-primary">
                        {String(idx + 1).padStart(2, "0")}
                      </span>
                      <span className="min-w-0 flex-1 break-words leading-relaxed text-foreground">
                        {flow}
                      </span>
                    </li>
                  ))}
                </ol>
              )}

              {orderedSlices.length > 0 && (
                <div className="space-y-2">
                  {highRiskFlows.length > 0 && (
                    <h4 className="text-xs font-medium text-muted-foreground">
                      {translate("agent:stageArchitectSlicePlanHeading", { defaultValue: "切片规划" })}
                      <span className="ml-2 font-mono tabular-nums">{orderedSlices.length}</span>
                    </h4>
                  )}
                  <ul className="divide-y divide-border/40 border-y border-border/60 text-xs">
                    {visibleSlices.map((slice, idx) => {
                      const title = formatTitle(slice.title || slice.slice_key);
                      return (
                        <li
                          key={slice.id}
                          className="flex flex-wrap items-center justify-between gap-2 py-2.5 transition-colors hover:bg-surface-hover/40"
                        >
                          <div className="flex min-w-0 flex-1 items-baseline gap-2.5">
                            {highRiskFlows.length === 0 && (
                              <span className="w-5 shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground">
                                {String(idx + 1).padStart(2, "0")}
                              </span>
                            )}
                            <span
                              className={cn(
                                "shrink-0 font-mono text-[11px] font-semibold",
                                priorityTextClass(slice.priority),
                              )}
                            >
                              {slice.priority}
                            </span>
                            {onSelectSlice ? (
                              <button
                                type="button"
                                onClick={() => onSelectSlice(slice.id)}
                                className="group inline-flex min-w-0 items-center gap-1 text-left font-medium text-foreground hover:text-primary focus-visible:outline-none"
                              >
                                <span className="truncate">{title}</span>
                                <ArrowUpRight className="size-3 shrink-0 opacity-0 transition-opacity group-hover:opacity-100" />
                              </button>
                            ) : (
                              <span className="truncate font-medium text-foreground">{title}</span>
                            )}
                          </div>
                          <div className="flex shrink-0 items-center gap-3 font-mono text-[11px] tabular-nums text-muted-foreground">
                            <span>
                              {slice.target_files.length} {translate("agent:files", { defaultValue: "文件 /" }).replace(/\s*\/\s*$/, "")}
                            </span>
                            <span>{statusLabels[slice.status] ?? slice.status}</span>
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                  {(hiddenSlicesCount > 0 || (expandSlices && orderedSlices.length > DEFAULT_SLICE_LIMIT)) && (
                    <button
                      type="button"
                      onClick={() => setExpandSlices((prev) => !prev)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
                    >
                      <span>
                        {expandSlices
                          ? translate("agent:stageCollapseList", { defaultValue: "收起" })
                          : translate("agent:stageExpandRemaining", {
                              count: hiddenSlicesCount,
                              defaultValue: "展开其余 {{count}} 项",
                            })}
                      </span>
                      <ChevronDown className={cn("size-3.5 transition-transform", expandSlices && "rotate-180")} />
                    </button>
                  )}
                </div>
              )}
            </div>
          )}
        </section>
      </div>

      {/* Project Security Map */}
      <section className="space-y-6">
        <h3 className="text-sm font-semibold text-foreground">
          {translate("agent:stageArchitectMapTitle", { defaultValue: "项目安全地图" })}
        </h3>

        {!hasAnyMapSection ? (
          <Empty>
            {translate("agent:stageArchitectNoMap", {
              defaultValue: "架构建模阶段尚未生成项目安全地图。",
            })}
          </Empty>
        ) : (
          <div className="space-y-6">
            {/* System Overview & Modules */}
            {(systemOverview || modules.length > 0) && (
              <div className="space-y-3 border-b border-border/50 pb-5">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  {translate("agent:stageArchitectSystemOverview", { defaultValue: "系统概况" })}
                </h4>
                {systemOverview && (
                  <p className="whitespace-pre-wrap text-sm leading-relaxed text-foreground/95">
                    {systemOverview}
                  </p>
                )}
                {modules.length > 0 && (
                  <div className="space-y-2 pt-1">
                    <h5 className="text-[11px] font-medium text-muted-foreground">
                      {translate("agent:stageArchitectModules", { defaultValue: "核心模块" })}
                    </h5>
                    <dl className="grid grid-cols-1 gap-x-6 divide-y divide-border/40 border-y border-border/50 sm:grid-cols-2 lg:grid-cols-3 sm:divide-y-0">
                      {modules.map((mod) => (
                        <div
                          key={mod.name}
                          className="flex items-baseline justify-between gap-2 py-2 sm:border-b sm:border-border/40"
                        >
                          <dt className="min-w-0 truncate font-mono text-xs font-medium text-foreground">
                            {mod.name}
                          </dt>
                          <dd className="shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground">
                            {translate("agent:stageArchitectModuleStats", {
                              files: mod.files_count ?? 0,
                              entrypoints: mod.entrypoints_count ?? 0,
                              defaultValue: "{{files}} 文件 · {{entrypoints}} 入口",
                            })}
                          </dd>
                        </div>
                      ))}
                    </dl>
                  </div>
                )}
              </div>
            )}

            {/* Roles & Identities */}
            {roles.length > 0 && (
              <div className="space-y-2.5 border-b border-border/50 pb-5">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  {translate("agent:stageArchitectRoles", { defaultValue: "角色与身份" })}
                </h4>
                <ul className="divide-y divide-border/40 border-t border-border/50 text-xs">
                  {roles.map((item, idx) => {
                    const refs = asStringList(item.evidence_refs);
                    return (
                      <li key={`${item.role}-${idx}`} className="space-y-1 py-2.5">
                        <div className="flex flex-wrap items-baseline justify-between gap-2">
                          <span className="font-semibold text-foreground">{item.role}</span>
                          {refs.length > 0 && (
                            <EvidenceRefList refs={refs} onOpenSource={onOpenSource} />
                          )}
                        </div>
                        {item.summary && (
                          <p className="leading-relaxed text-muted-foreground">{item.summary}</p>
                        )}
                      </li>
                    );
                  })}
                </ul>
              </div>
            )}

            {/* Trust Boundaries / Security Assumptions */}
            {trustBoundaries.length > 0 && (
              <div className="space-y-2.5 border-b border-border/50 pb-5">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  {translate("agent:stageArchitectTrustBoundaries", {
                    defaultValue: "信任边界与安全前提",
                  })}
                </h4>
                <ul className="space-y-2.5">
                  {trustBoundaries.map((tb, idx) => {
                    const loc = locationLabel(tb.file_path ?? null, tb.line ?? null);
                    return (
                      <li
                        key={`${tb.title}-${idx}`}
                        className="border-l-2 border-warning/70 pl-3 text-xs"
                      >
                        <div className="flex flex-wrap items-baseline justify-between gap-2">
                          <span className="font-medium text-foreground">{tb.title}</span>
                          {loc && (
                            <SourceRefLink
                              label={loc}
                              target={
                                tb.file_path
                                  ? {
                                      filePath: tb.file_path,
                                      lineStart: tb.line ?? undefined,
                                      lineEnd: tb.line ?? undefined,
                                    }
                                  : null
                              }
                              onOpenSource={onOpenSource}
                            />
                          )}
                        </div>
                        {tb.detail && (
                          <p className="mt-0.5 leading-relaxed text-muted-foreground">{tb.detail}</p>
                        )}
                      </li>
                    );
                  })}
                </ul>
              </div>
            )}

            {/* Crown Jewels */}
            {(crownJewels.dataAndStorage.length > 0 || crownJewels.credentialsAndSecrets.length > 0) && (
              <div className="space-y-3 border-b border-border/50 pb-5">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  {translate("agent:stageArchitectCrownJewels", { defaultValue: "核心保护资产" })}
                </h4>
                <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                  {crownJewels.dataAndStorage.length > 0 && (
                    <div className="space-y-2">
                      <h5 className="text-xs font-medium text-foreground">
                        {translate("agent:stageArchitectDataStorage", { defaultValue: "数据与存储" })}
                      </h5>
                      <ul className="divide-y divide-border/40 border-y border-border/50 text-xs">
                        {crownJewels.dataAndStorage.map((asset, idx) => {
                          const refs = asStringList(asset.evidence_refs);
                          return (
                            <li key={`${asset.label}-${idx}`} className="space-y-0.5 py-2">
                              <div className="flex flex-wrap items-baseline justify-between gap-2">
                                <span className="font-medium text-foreground">{asset.label}</span>
                                {refs.length > 0 && (
                                  <EvidenceRefList refs={refs} onOpenSource={onOpenSource} />
                                )}
                              </div>
                              {asset.detail && <p className="text-muted-foreground">{asset.detail}</p>}
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  )}

                  {crownJewels.credentialsAndSecrets.length > 0 && (
                    <div className="space-y-2">
                      <h5 className="text-xs font-medium text-foreground">
                        {translate("agent:stageArchitectCredsSecrets", {
                          defaultValue: "凭据与密钥（脱敏）",
                        })}
                      </h5>
                      <ul className="divide-y divide-border/40 border-y border-border/50 text-xs">
                        {crownJewels.credentialsAndSecrets.map((asset, idx) => {
                          const refs = asStringList(asset.evidence_refs);
                          return (
                            <li key={`${asset.label}-${idx}`} className="space-y-0.5 py-2">
                              <div className="flex flex-wrap items-baseline justify-between gap-2">
                                <span className="font-medium text-foreground">{asset.label}</span>
                                {refs.length > 0 && (
                                  <EvidenceRefList refs={refs} onOpenSource={onOpenSource} />
                                )}
                              </div>
                              {asset.detail && (
                                <p className="break-words font-mono text-[11px] text-muted-foreground">
                                  {asset.detail}
                                </p>
                              )}
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* Security Controls Line-by-Line Audit */}
            {securityControls.length > 0 && (
              <div className="space-y-2.5">
                <h4 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  <ShieldCheck className="size-3.5 text-success" />
                  <span>
                    {translate("agent:stageArchitectControls", { defaultValue: "防御原语逐项核查" })}
                  </span>
                  <span className="font-mono tabular-nums">({securityControls.length})</span>
                </h4>
                <ul className="divide-y divide-border/40 border-y border-border/60 text-xs">
                  {securityControls.map((ctrl, idx) => {
                    const loc = locationLabel(ctrl.file_path ?? null, ctrl.line ?? null);
                    const tone = controlStatusTone(ctrl.status);
                    return (
                      <li
                        key={`${ctrl.name}-${loc}-${idx}`}
                        className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 py-2.5"
                      >
                        <div className="flex min-w-0 flex-1 flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
                          <span className="font-medium text-foreground">{ctrl.name}</span>
                          {ctrl.category && (
                            <span className="font-mono text-[11px] text-muted-foreground">
                              {ctrl.category}
                            </span>
                          )}
                          {ctrl.scope && (
                            <span className="text-muted-foreground">{ctrl.scope}</span>
                          )}
                          {ctrl.status && (
                            <span className={cn("inline-flex items-center gap-1 text-[11px]", tone.text)}>
                              <span aria-hidden="true" className={cn("size-1.5 rounded-full", tone.dot)} />
                              {ctrl.status}
                            </span>
                          )}
                        </div>
                        {loc && (
                          <SourceRefLink
                            label={loc}
                            target={
                              ctrl.file_path
                                ? {
                                    filePath: ctrl.file_path,
                                    lineStart: ctrl.line ?? undefined,
                                    lineEnd: ctrl.line ?? undefined,
                                  }
                                : null
                            }
                            onOpenSource={onOpenSource}
                            className="shrink-0"
                          />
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
    </div>
  );
}
