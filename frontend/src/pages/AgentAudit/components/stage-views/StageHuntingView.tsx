import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { isAxiosError } from "axios";
import { toast } from "sonner";
import { ArrowUpRight, ChevronDown, Loader2 } from "lucide-react";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import {
  expandAgentTaskSlices,
  type AgentTask,
  type AgentTreeNode,
  type AuditBlackboardNote,
  type AuditSlice,
} from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import { formatTitle } from "../../utils";
import { statusLabels } from "../../workbench";
import { AttackPathGraph } from "../AttackPathGraph";
import { Empty } from "../WorkbenchUI";
import { DomainHotspotsSection } from "./DomainHotspotsSection";
import {
  asCallChains,
  asObject,
  flattenTree,
  formatDurationMs,
  NODE_STATUS_RANK,
  priorityColor,
  SLICE_STATUS_RANK,
} from "./helpers";

// ============ 1. StageHuntingView ============

export interface StageHuntingViewProps {
  task: AgentTask;
  slices: AuditSlice[] | null;
  treeNodes: AgentTreeNode[];
  notes: AuditBlackboardNote[] | null;
  onSelectAgent?: (agentId: string) => void;
  onSelectFinding?: (id: string) => void;
  onSlicesExpanded?: () => void;
}

export function StageHuntingView({
  task,
  slices,
  treeNodes,
  notes,
  onSelectAgent,
  onSlicesExpanded,
}: StageHuntingViewProps) {
  const { t: translate } = useTranslation();
  const [expandHunters, setExpandHunters] = useState(false);
  const [selectedSliceIds, setSelectedSliceIds] = useState<Set<string>>(() => new Set());
  const [expandingSlices, setExpandingSlices] = useState(false);

  const slicesById = useMemo(
    () => new Map((slices ?? []).map((slice) => [slice.id, slice])),
    [slices],
  );

  const hunterNodes = useMemo(() => {
    const flat = flattenTree(treeNodes);
    const nonMgmt = flat.filter((node) => {
      const role = (node.role || node.agent_type || "").toLowerCase();
      if (["orchestrator", "architect", "critic", "arbiter", "verifier"].includes(role)) {
        return false;
      }
      if (node.agent_id === "orchestrator") return false;
      return true;
    });
    const list = nonMgmt.length > 0 ? nonMgmt : flat;
    return [...list].sort(
      (a, b) =>
        (NODE_STATUS_RANK[a.status] ?? 9) - (NODE_STATUS_RANK[b.status] ?? 9) ||
        b.findings_count - a.findings_count,
    );
  }, [treeNodes]);

  const activeHunterCount = useMemo(
    () => hunterNodes.filter((n) => n.status === "running").length,
    [hunterNodes],
  );

  const callChains = useMemo(
    () => asCallChains(task.repo_stats?.call_chains),
    [task.repo_stats],
  );
  const compositionalSummaries = useMemo(
    () => asObject(task.repo_stats?.compositional_summaries) ?? undefined,
    [task.repo_stats],
  );

  const sliceTypeLabel = (rawType: string): string => {
    const norm = (rawType || "").toLowerCase();
    if (norm === "variant_expansion" || norm.includes("variant")) {
      return translate("agent:stageSliceTypeVariant", { defaultValue: "变体扩扫" });
    }
    if (norm === "entrypoint_module" || norm.includes("entrypoint")) {
      return translate("agent:stageSliceTypeEntrypoint", { defaultValue: "入口模块" });
    }
    if (norm.includes("auth") || norm.includes("acl")) {
      return translate("agent:stageSliceTypeAuthz", { defaultValue: "鉴权边界" });
    }
    if (norm.includes("dataflow") || norm.includes("chain") || norm.includes("taint")) {
      return translate("agent:stageSliceTypeDataflow", { defaultValue: "污点链路" });
    }
    if (norm.includes("sink")) {
      return translate("agent:stageSliceTypeSink", { defaultValue: "危险汇点" });
    }
    if (norm.includes("quick") || norm.includes("file_scan") || norm === "file") {
      return translate("agent:stageSliceTypeQuick", { defaultValue: "逐文件通读" });
    }
    return rawType || translate("agent:stageSliceTypeOther", { defaultValue: "其他切片" });
  };

  const { sliceGroups, skippedScopeSlices, skippedBudgetSlices, allSkippedSlices } = useMemo(() => {
    const active: AuditSlice[] = [];
    const skippedScope: AuditSlice[] = [];
    const skippedBudget: AuditSlice[] = [];
    for (const slice of slices ?? []) {
      if (slice.status === "skipped_scope") skippedScope.push(slice);
      else if (slice.status === "skipped_budget") skippedBudget.push(slice);
      else active.push(slice);
    }
    const map = new Map<string, AuditSlice[]>();
    for (const slice of active) {
      const key = slice.slice_type || "other";
      const bucket = map.get(key);
      if (bucket) bucket.push(slice);
      else map.set(key, [slice]);
    }
    const groups = Array.from(map.entries())
      .map(([sliceType, items]) => {
        const sorted = [...items].sort(
          (a, b) =>
            (SLICE_STATUS_RANK[a.status] ?? 9) - (SLICE_STATUS_RANK[b.status] ?? 9) ||
            a.priority.localeCompare(b.priority),
        );
        const completed = sorted.filter((s) => s.status === "completed").length;
        const findingsTotal = sorted.reduce((sum, s) => sum + (s.findings_count ?? 0), 0);
        return { sliceType, items: sorted, completed, findingsTotal };
      })
      .sort((a, b) => {
        // Keep variant_expansion prominently visible right after primary modules
        if (a.sliceType === "variant_expansion" && b.sliceType !== "variant_expansion") return 1;
        if (b.sliceType === "variant_expansion" && a.sliceType !== "variant_expansion") return -1;
        return b.items.length - a.items.length;
      });
    skippedScope.sort((a, b) => a.priority.localeCompare(b.priority));
    skippedBudget.sort((a, b) => a.priority.localeCompare(b.priority));
    return {
      sliceGroups: groups,
      skippedScopeSlices: skippedScope,
      skippedBudgetSlices: skippedBudget,
      allSkippedSlices: [...skippedScope, ...skippedBudget],
    };
  }, [slices]);

  const skippedIdSet = useMemo(
    () => new Set(allSkippedSlices.map((s) => s.id)),
    [allSkippedSlices],
  );
  const validSelectedIds = useMemo(
    () => [...selectedSliceIds].filter((id) => skippedIdSet.has(id)),
    [selectedSliceIds, skippedIdSet],
  );
  const allSkippedSelected =
    allSkippedSlices.length > 0 && validSelectedIds.length === allSkippedSlices.length;

  const toggleSliceSelection = (sliceId: string) => {
    setSelectedSliceIds((prev) => {
      const next = new Set(prev);
      if (next.has(sliceId)) next.delete(sliceId);
      else next.add(sliceId);
      return next;
    });
  };

  const toggleSelectAllSkipped = () => {
    if (allSkippedSelected) {
      setSelectedSliceIds(new Set());
    } else {
      setSelectedSliceIds(new Set(allSkippedSlices.map((s) => s.id)));
    }
  };

  const handleExpandSelectedSlices = async () => {
    if (expandingSlices || validSelectedIds.length === 0) return;
    setExpandingSlices(true);
    try {
      const res = await expandAgentTaskSlices(task.id, { slice_ids: validSelectedIds });
      const count = res?.expanded_slice_ids?.length || validSelectedIds.length;
      toast.success(
        translate("agent:expandSlicesSuccess", {
          count,
          defaultValue: "已将 {{count}} 个切片加入追加深挖队列",
        }),
      );
      setSelectedSliceIds(new Set());
      onSlicesExpanded?.();
    } catch (error) {
      const detail =
        isAxiosError(error) && typeof error.response?.data?.detail === "string"
          ? error.response.data.detail.trim()
          : error instanceof Error && error.message.trim()
            ? error.message.trim()
            : "";
      const baseMsg = translate("agent:expandSlicesFailed", {
        defaultValue: "追加深挖提交失败",
      });
      toast.error(detail ? `${baseMsg}: ${detail}` : baseMsg);
    } finally {
      setExpandingSlices(false);
    }
  };

  const visibleHunters = expandHunters ? hunterNodes : hunterNodes.slice(0, 8);
  const hiddenHuntersCount = Math.max(0, hunterNodes.length - visibleHunters.length);

  return (
    <div className="space-y-6">
      {/* Hairline summary strip */}
      <dl className="grid grid-cols-2 border-b border-border/50 pb-4 sm:grid-cols-4 sm:divide-x sm:divide-border/50">
        <div className="py-1 sm:pr-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:stageHuntingSlicesCompleted", { defaultValue: "切片进度" })}
          </dt>
          <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-foreground">
            {task.slices_completed} / {task.slices_total}
          </dd>
        </div>
        <div className="py-1 sm:px-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:stageHuntingActiveHunters", { defaultValue: "活跃狩猎员" })}
          </dt>
          <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-foreground">
            {activeHunterCount}
            <span className="ml-1.5 text-xs font-normal text-muted-foreground">
              / {hunterNodes.length}
            </span>
          </dd>
        </div>
        <div className="py-1 sm:px-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:callChainsTitle", { defaultValue: "多跳调用链" })}
          </dt>
          <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-foreground">
            {callChains.length}
          </dd>
        </div>
        <div className="py-1 sm:pl-4">
          <dt className="text-[11px] text-muted-foreground">
            {translate("agent:stageHuntingBlackboardNotes", { defaultValue: "黑板沉淀" })}
          </dt>
          <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-foreground">
            {notes?.length ?? 0}
          </dd>
        </div>
      </dl>

      <DomainHotspotsSection task={task} />

      {task.repo_stats?.ensemble_summary && (
        <section className="space-y-2 border-b border-border/50 pb-4">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 className="text-sm font-semibold text-foreground">
              {translate("agent:ensembleSummaryTitle")}
            </h3>
            <span className="font-mono text-xs text-muted-foreground">
              {translate("agent:ensembleSummaryStats", {
                completed: task.repo_stats.ensemble_summary.completed_passes ?? 0,
                total: task.repo_stats.ensemble_summary.pass_count ?? 0,
                raw: task.repo_stats.ensemble_summary.raw_candidates_total ?? 0,
                merged: task.repo_stats.ensemble_summary.merged_candidates_total ?? 0,
                unanimous: task.repo_stats.ensemble_summary.unanimous_count ?? 0,
                majority: task.repo_stats.ensemble_summary.majority_count ?? 0,
                single: task.repo_stats.ensemble_summary.single_pass_count ?? 0,
              })}
            </span>
          </div>
          {Array.isArray(task.repo_stats.ensemble_summary.passes) &&
            task.repo_stats.ensemble_summary.passes.length > 0 && (
              <div className="divide-y divide-border/40 text-xs">
                {task.repo_stats.ensemble_summary.passes.map(p => (
                  <div key={p.pass_index} className="flex flex-wrap items-center justify-between gap-2 py-1.5 font-mono">
                    <span className="text-foreground">
                      P{p.pass_index}/{task.repo_stats?.ensemble_summary?.pass_count ?? "?"} · {p.label}
                    </span>
                    <span className="text-muted-foreground">
                      temp={p.temperature} · {p.slices_completed} slices · {p.raw_findings} raw · {p.status}
                    </span>
                  </div>
                ))}
              </div>
            )}
        </section>
      )}

      {/* Active / Recent Hunter Rows */}
      <section className="space-y-2.5">
        <div className="flex items-baseline justify-between gap-2">
          <h3 className="text-sm font-semibold text-foreground">
            {translate("agent:stageHuntingHuntersTitle", { defaultValue: "狩猎员运行态" })}
          </h3>
          <span className="font-mono text-xs tabular-nums text-muted-foreground">
            {hunterNodes.length}
          </span>
        </div>

        {hunterNodes.length === 0 ? (
          <p className="border-y border-border/50 py-5 text-center text-xs text-muted-foreground">
            {translate("agent:stageHuntingNoHunters", {
              defaultValue: "暂无活跃或已完成的狩猎员记录。",
            })}
          </p>
        ) : (
          <>
            <ul className="divide-y divide-border/40 border-y border-border/60 text-xs">
              {visibleHunters.map((node) => {
                const running = node.status === "running";
                const failed =
                  node.status === "failed" ||
                  node.status === "timed_out" ||
                  node.status === "max_iterations" ||
                  node.status === "budget_exhausted";
                const linkedSlice = node.slice_id ? slicesById.get(node.slice_id) : undefined;
                const displayName = formatTitle(node.agent_name) || node.agent_id;

                return (
                  <li
                    key={node.agent_id}
                    className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 py-2.5 transition-colors hover:bg-surface-hover/40"
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-2.5">
                      <span
                        aria-hidden="true"
                        className={cn(
                          "relative size-2 shrink-0 rounded-full",
                          running
                            ? "bg-success"
                            : node.status === "completed"
                              ? "bg-success/80"
                              : failed
                                ? "bg-severity-critical"
                                : "bg-muted-foreground/50",
                        )}
                      >
                        {running && (
                          <span className="absolute inset-0 rounded-full bg-success motion-safe:animate-ping" />
                        )}
                      </span>
                      {onSelectAgent ? (
                        <button
                          type="button"
                          onClick={() => onSelectAgent(node.agent_id)}
                          className="group inline-flex min-w-0 items-center gap-1 font-mono font-medium text-foreground hover:text-primary focus-visible:outline-none"
                        >
                          <span className="truncate">{displayName}</span>
                          <ArrowUpRight className="size-3 shrink-0 opacity-0 transition-opacity group-hover:opacity-100" />
                        </button>
                      ) : (
                        <span className="truncate font-mono font-medium text-foreground">
                          {displayName}
                        </span>
                      )}
                      {linkedSlice && (
                        <span className="hidden truncate text-muted-foreground sm:inline">
                          {formatTitle(linkedSlice.title || linkedSlice.slice_key)}
                        </span>
                      )}
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-3 font-mono text-[11px] tabular-nums text-muted-foreground">
                      <span>{statusLabels[node.status] ?? node.status}</span>
                      <span>
                        {translate("agent:rounds", {
                          value1: node.iterations ?? 0,
                          defaultValue: "{{value1}} 轮",
                        })}
                      </span>
                      <span>
                        {translate("agent:stageHuntingToolCalls", {
                          count: node.tool_calls ?? 0,
                          defaultValue: "{{count}} 次工具",
                        })}
                      </span>
                      {node.findings_count > 0 && (
                        <span className="font-semibold text-severity-critical">
                          {node.findings_count} {translate("agent:findings", { defaultValue: "发现" })}
                        </span>
                      )}
                      <span>{formatDurationMs(node.duration_ms)}</span>
                    </div>
                  </li>
                );
              })}
            </ul>

            {(hiddenHuntersCount > 0 || (expandHunters && hunterNodes.length > 8)) && (
              <button
                type="button"
                onClick={() => setExpandHunters((prev) => !prev)}
                className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
              >
                <span>
                  {expandHunters
                    ? translate("agent:stageCollapseList", { defaultValue: "收起" })
                    : translate("agent:stageExpandRemaining", {
                        count: hiddenHuntersCount,
                        defaultValue: "展开其余 {{count}} 项",
                      })}
                </span>
                <ChevronDown className={cn("size-3.5 transition-transform", expandHunters && "rotate-180")} />
              </button>
            )}
          </>
        )}
      </section>

      {/* Slice Matrix grouped by slice_type */}
      <section className="space-y-4">
        <div className="flex items-baseline justify-between gap-2">
          <h3 className="text-sm font-semibold text-foreground">
            {translate("agent:stageHuntingSliceMatrixTitle", { defaultValue: "审计切片矩阵" })}
          </h3>
          <span className="font-mono text-xs tabular-nums text-muted-foreground">
            {slices?.length ?? 0}
          </span>
        </div>

        {sliceGroups.length === 0 && allSkippedSlices.length === 0 ? (
          <Empty>{translate("agent:noAuditSlicesYet", { defaultValue: "尚无审计切片" })}</Empty>
        ) : (
          <div className="space-y-5">
            {sliceGroups.map((group) => (
              <div key={group.sliceType} className="space-y-1.5">
                <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-border/60 pb-1.5">
                  <div className="flex items-baseline gap-2">
                    <h4 className="text-xs font-semibold text-foreground">
                      {sliceTypeLabel(group.sliceType)}
                    </h4>
                    <span className="font-mono text-[11px] text-muted-foreground">
                      {group.sliceType}
                    </span>
                  </div>
                  <div className="flex items-center gap-3 font-mono text-[11px] tabular-nums text-muted-foreground">
                    <span>
                      {group.completed}/{group.items.length}
                    </span>
                    {group.findingsTotal > 0 && (
                      <span className="text-severity-critical">
                        {group.findingsTotal} {translate("agent:findings", { defaultValue: "发现" })}
                      </span>
                    )}
                  </div>
                </div>

                <ul className="divide-y divide-border/40 text-xs">
                  {group.items.map((slice) => {
                    const isRunningSlice = slice.status === "running" || slice.status === "active";
                    return (
                      <li
                        key={slice.id}
                        className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-2.5 transition-colors hover:bg-surface-hover/40"
                      >
                        <div className="flex min-w-0 flex-1 items-baseline gap-2.5">
                          <span
                            className={cn(
                              "shrink-0 font-mono text-[11px] font-semibold",
                              priorityColor(slice.priority),
                            )}
                          >
                            {slice.priority}
                          </span>
                          <span className="min-w-0 truncate font-medium text-foreground">
                            {formatTitle(slice.title || slice.slice_key)}
                          </span>
                          {slice.assigned_agent_id && onSelectAgent && (
                            <button
                              type="button"
                              onClick={() => onSelectAgent(slice.assigned_agent_id!)}
                              className="shrink-0 font-mono text-[11px] text-primary hover:underline"
                            >
                              {formatTitle(slice.assigned_agent_id)}
                            </button>
                          )}
                        </div>

                        <div className="flex shrink-0 flex-wrap items-center gap-3 font-mono text-[11px] tabular-nums text-muted-foreground">
                          <span>
                            {slice.target_files.length}{" "}
                            {translate("agent:files", { defaultValue: "文件 /" }).replace(/\s*\/\s*$/, "")}
                          </span>
                          {slice.findings_count > 0 && (
                            <span className="font-semibold text-severity-critical">
                              {slice.findings_count} {translate("agent:findings", { defaultValue: "发现" })}
                            </span>
                          )}
                          <span className={cn(isRunningSlice && "text-success font-medium")}>
                            {statusLabels[slice.status] ?? slice.status}
                          </span>
                          <span>{formatDurationMs(slice.duration_ms)}</span>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </div>
            ))}

            {allSkippedSlices.length > 0 && (
              <div className="space-y-4 border-t border-border/60 pt-4 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                    <h4 className="text-xs font-semibold text-foreground">
                      {translate("agent:skippedSlicesHeading", {
                        defaultValue: "跳过 / 暂缓切片",
                      })}
                    </h4>
                    {skippedScopeSlices.length > 0 && (
                      <span className="font-mono text-[11px] text-primary">
                        {translate("agent:skippedScopeBadge", { defaultValue: "档位跳过" })}{" "}
                        {skippedScopeSlices.length}
                      </span>
                    )}
                    {skippedBudgetSlices.length > 0 && (
                      <span className="font-mono text-[11px] text-warning">
                        {translate("agent:skippedBudgetBadge", { defaultValue: "预算跳过" })}{" "}
                        {skippedBudgetSlices.length}
                      </span>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-3">
                    <button
                      type="button"
                      disabled={expandingSlices}
                      onClick={toggleSelectAllSkipped}
                      className="text-xs text-muted-foreground underline-offset-2 transition-colors hover:text-foreground hover:underline disabled:opacity-50"
                    >
                      {allSkippedSelected
                        ? translate("agent:clearSelectedSlices", { defaultValue: "清空勾选" })
                        : translate("agent:selectAllSkippedSlices", {
                            defaultValue: "全选跳过切片",
                          })}
                    </button>

                    <button
                      type="button"
                      disabled={expandingSlices || validSelectedIds.length === 0}
                      onClick={handleExpandSelectedSlices}
                      className="inline-flex h-8 items-center gap-1.5 border border-primary/60 bg-primary/10 px-3 font-mono text-xs font-medium text-primary transition-colors hover:bg-primary/20 disabled:cursor-not-allowed disabled:opacity-45"
                    >
                      {expandingSlices && (
                        <Loader2 className="size-3.5 motion-safe:animate-spin" />
                      )}
                      <span>
                        {expandingSlices
                          ? translate("agent:expandingSlices", {
                              defaultValue: "正在提交追加深挖…",
                            })
                          : validSelectedIds.length > 0
                            ? translate("agent:expandSelectedSlicesCount", {
                                count: validSelectedIds.length,
                                defaultValue: "追加深挖选中切片 ({{count}})",
                              })
                            : translate("agent:expandSelectedSlices", {
                                defaultValue: "追加深挖选中切片",
                              })}
                      </span>
                    </button>
                  </div>
                </div>

                {[
                  {
                    kind: "skipped_scope" as const,
                    items: skippedScopeSlices,
                    title: translate("agent:skippedScopeGroupTitle", {
                      defaultValue: "档位跳过切片",
                    }),
                    hint: translate("agent:skippedScopeGroupHint", {
                      defaultValue: "当前审计档位未覆盖的次级切片，勾选后可按需追加深挖。",
                    }),
                    badge: translate("agent:skippedScopeBadge", {
                      defaultValue: "档位跳过",
                    }),
                    accentBorder: "border-primary/60",
                    badgeTone: "text-primary",
                  },
                  {
                    kind: "skipped_budget" as const,
                    items: skippedBudgetSlices,
                    title: translate("agent:skippedBudgetGroupTitle", {
                      defaultValue: "预算跳过切片",
                    }),
                    hint: translate("agent:skippedBudgetGroupHint", {
                      defaultValue: "因 Token 或时间配额暂缓的切片，勾选后可追加深挖。",
                    }),
                    badge: translate("agent:skippedBudgetBadge", {
                      defaultValue: "预算跳过",
                    }),
                    accentBorder: "border-warning/60",
                    badgeTone: "text-warning",
                  },
                ]
                  .filter((section) => section.items.length > 0)
                  .map((section) => (
                    <div
                      key={section.kind}
                      data-slice-group={section.kind}
                      className="space-y-1.5"
                    >
                      <div
                        className={cn(
                          "border-l-2 pl-2.5 py-0.5 space-y-0.5",
                          section.accentBorder,
                        )}
                      >
                        <div className="flex items-baseline justify-between gap-2">
                          <span className="font-medium text-foreground">{section.title}</span>
                          <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                            {section.items.length}
                          </span>
                        </div>
                        <p className="text-[11px] text-muted-foreground">{section.hint}</p>
                      </div>

                      <ul className="divide-y divide-border/40 border-y border-border/50">
                        {section.items.map((slice) => {
                          const title = formatTitle(slice.title || slice.slice_key);
                          const checked = selectedSliceIds.has(slice.id);
                          return (
                            <li
                              key={slice.id}
                              data-slice-status={section.kind}
                              className={cn(
                                "flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-2 transition-colors hover:bg-surface-hover/40",
                                checked && "bg-primary/[0.05]",
                              )}
                            >
                              <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-2.5">
                                <ChoiceIndicator
                                  type="checkbox"
                                  checked={checked}
                                  disabled={expandingSlices}
                                  aria-label={translate("agent:selectSliceCheckbox", {
                                    title,
                                    defaultValue: "选择切片 {{title}}",
                                  })}
                                  onChange={() => toggleSliceSelection(slice.id)}
                                />
                                <span
                                  className={cn(
                                    "shrink-0 font-mono text-[11px] font-semibold",
                                    priorityColor(slice.priority),
                                  )}
                                >
                                  {slice.priority}
                                </span>
                                <span className="min-w-0 truncate font-medium text-foreground">
                                  {title}
                                </span>
                              </label>

                              <div className="flex shrink-0 items-center gap-3 font-mono text-[11px] tabular-nums">
                                <span className="text-muted-foreground">
                                  {slice.target_files.length}{" "}
                                  {translate("agent:files", { defaultValue: "文件 /" }).replace(
                                    /\s*\/\s*$/,
                                    "",
                                  )}
                                </span>
                                <span className={cn("font-medium", section.badgeTone)}>
                                  {section.badge}
                                </span>
                              </div>
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  ))}
              </div>
            )}
          </div>
        )}
      </section>

      {/* Embedded Multi-Hop AttackPathGraph */}
      {callChains.length > 0 && (
        <section className="space-y-3 border-t border-border/50 pt-5">
          <div className="flex items-baseline justify-between gap-2">
            <h3 className="text-sm font-semibold text-foreground">
              {translate("agent:stageHuntingAttackGraphTitle", { defaultValue: "多跳调用链拓扑" })}
            </h3>
            <span className="font-mono text-xs tabular-nums text-muted-foreground">
              {callChains.length}
            </span>
          </div>
          <AttackPathGraph
            chains={callChains}
            compositionalSummaries={compositionalSummaries}
          />
        </section>
      )}
    </div>
  );
}

