import { useMemo, useSyncExternalStore } from "react";
import { useTranslation } from "react-i18next";
import { ChevronRight, Loader2, Terminal } from "lucide-react";
import { cn } from "@/shared/utils/utils";
import { formatTitle } from "../utils";
import { locationLabel, statusLabels } from "../workbench";
import {
  compactPath,
  formatRailTime,
  PHASE_LIVE_KEYS,
  resolveAgentRole,
  resolveRoleLabel,
  ROLE_META,
  SEVERITY_DOT_CLASS,
  SEVERITY_ORDER,
  translateToolCall,
  translateTraceEventRow,
} from "./live-activity-rail/format";
import { collectRoleActivityGroups, groupItemsByCategory } from "./live-activity-rail/grouping";
import type {
  LiveActivityRailProps,
  RailActivityItem,
  RailActivityKind,
  RailAgentGroup,
  RailRoleGroup,
  RailRoleKey,
  RailTranslator,
} from "./live-activity-rail/types";

export {
  collectRoleActivityGroups,
  compactPath,
  formatRailTime,
  resolveAgentRole,
  translateToolCall,
  translateTraceEventRow,
  type LiveActivityRailProps,
  type RailActivityItem,
  type RailActivityKind,
  type RailAgentGroup,
  type RailRoleGroup,
  type RailRoleKey,
};

const FAILED_NODE_STATUSES = new Set(["failed", "timed_out", "max_iterations", "budget_exhausted"]);

const CATEGORY_LABEL_META: Record<RailActivityKind, { key: string; zh: string; en: string }> = {
  read: { key: "agent:railCategoryRead", zh: "文件读取", en: "File reads" },
  search: { key: "agent:railCategorySearch", zh: "代码搜索", en: "Searches" },
  tool: { key: "agent:railCategoryTool", zh: "工具操作", en: "Tools" },
  event: { key: "agent:railCategoryEvent", zh: "状态事件", en: "Events" },
};

const COMPACT_COUNT_META: Record<
  Exclude<RailActivityKind, "event">,
  { key: string; zh: string; en: string; titleZh: string; titleEn: string }
> = {
  read: { key: "agent:railCountReadShort", zh: "读", en: "R", titleZh: "次读取", titleEn: "reads" },
  search: { key: "agent:railCountSearchShort", zh: "搜", en: "S", titleZh: "次搜索", titleEn: "searches" },
  tool: { key: "agent:railCountToolShort", zh: "工", en: "T", titleZh: "次工具", titleEn: "tools" },
};

function buildAgentSubtitle(agentGroup: RailAgentGroup): string {
  const parts: string[] = [];
  const label = agentGroup.agentLabel.trim();
  const displayLower = agentGroup.displayName.trim().toLowerCase();
  const id = agentGroup.agentId.trim();

  if (label && label.toLowerCase() !== displayLower) {
    parts.push(label);
  }
  if (id && id.toLowerCase() !== displayLower && id.toLowerCase() !== label.toLowerCase()) {
    parts.push(id);
  }
  return parts.join(" · ");
}

function ActivityItemRow({
  item,
  onSelectFinding,
}: {
  item: RailActivityItem;
  onSelectFinding: (findingId: string) => void;
}) {
  return (
    <li className="flex items-baseline justify-between gap-2 text-xs leading-snug">
      <span className="flex min-w-0 flex-1 items-baseline gap-1.5">
        {item.status === "running" && (
          <Loader2
            aria-hidden="true"
            className="size-3 shrink-0 self-center text-primary motion-safe:animate-spin"
          />
        )}
        {item.findingId ? (
          <button
            type="button"
            onClick={() => onSelectFinding(item.findingId!)}
            className="min-w-0 truncate text-left text-foreground underline-offset-2 hover:text-primary hover:underline"
            title={item.text}
          >
            {item.text}
          </button>
        ) : (
          <span
            className={cn(
              "min-w-0 truncate",
              item.status === "failed" ? "text-severity-critical" : "text-foreground/90",
            )}
            title={item.text}
          >
            {item.text}
          </span>
        )}
      </span>
      {item.time && (
        <time className="shrink-0 font-mono text-[10px] tabular-nums text-muted-foreground">
          {item.time}
        </time>
      )}
    </li>
  );
}

function AgentSubGroupCard({
  agentGroup,
  isEn,
  translate,
  onSelectFinding,
}: {
  agentGroup: RailAgentGroup;
  isEn: boolean;
  translate: RailTranslator;
  onSelectFinding: (findingId: string) => void;
}) {
  const buckets = groupItemsByCategory(agentGroup);
  const subtitle = buildAgentSubtitle(agentGroup);
  const isFailed = !agentGroup.hasRunning && !!agentGroup.treeStatus && FAILED_NODE_STATUSES.has(agentGroup.treeStatus);
  const isCompleted = !agentGroup.hasRunning && agentGroup.treeStatus === "completed";

  const countEntries: Array<{ kind: Exclude<RailActivityKind, "event">; count: number }> = [
    { kind: "read", count: agentGroup.readCount },
    { kind: "search", count: agentGroup.searchCount },
    { kind: "tool", count: agentGroup.toolCount },
  ].filter((entry): entry is { kind: Exclude<RailActivityKind, "event">; count: number } => entry.count > 0);

  return (
    <div
      role="group"
      aria-label={agentGroup.displayName}
      data-agent-id={agentGroup.agentId}
      data-agent-slot={agentGroup.slotLabel}
      data-running={agentGroup.hasRunning ? "true" : "false"}
      className={cn(
        "space-y-1.5 rounded-md border px-2.5 py-2 transition-colors",
        agentGroup.hasRunning
          ? "border-success/45 bg-surface-sunken/55"
          : isFailed
            ? "border-severity-critical/40 bg-surface-sunken/40"
            : "border-border/60 bg-surface-sunken/35",
      )}
    >
      <div className="space-y-0.5">
        <div className="flex items-center justify-between gap-2">
          <span
            className="inline-flex min-w-0 items-center gap-1.5 text-[11px] font-semibold tracking-tight text-foreground"
            title={subtitle ? `${agentGroup.displayName} · ${subtitle}` : agentGroup.displayName}
          >
            {agentGroup.hasRunning ? (
              <span aria-hidden="true" className="relative flex size-2 shrink-0">
                <span className="absolute inset-0 rounded-full bg-success/70 motion-safe:animate-ping" />
                <span className="relative size-2 rounded-full bg-success" />
              </span>
            ) : (
              <span
                aria-hidden="true"
                className={cn(
                  "size-1.5 shrink-0 rounded-full",
                  isFailed ? "bg-severity-critical" : isCompleted ? "bg-success/75" : "bg-muted-foreground/60",
                )}
              />
            )}
            <span className="truncate">{agentGroup.displayName}</span>
          </span>

          {countEntries.length > 0 && (
            <span className="flex shrink-0 items-center gap-1 font-mono text-[10px] tabular-nums text-muted-foreground">
              {countEntries.map(({ kind, count }) => {
                const meta = COMPACT_COUNT_META[kind];
                const prefix = translate(meta.key, { defaultValue: isEn ? meta.en : meta.zh });
                const title = isEn ? `${count} ${meta.titleEn}` : `${count} ${meta.titleZh}`;
                return (
                  <span
                    key={kind}
                    title={title}
                    className="rounded border border-border/50 bg-background/60 px-1 py-px"
                  >
                    {prefix}
                    {count}
                  </span>
                );
              })}
            </span>
          )}
        </div>

        {(subtitle || agentGroup.latestTime) && (
          <div className="flex items-center justify-between gap-2 text-[10px] text-muted-foreground">
            <span className="min-w-0 truncate font-mono" title={subtitle}>
              {subtitle}
            </span>
            {agentGroup.latestTime && (
              <time className="shrink-0 font-mono tabular-nums">{agentGroup.latestTime}</time>
            )}
          </div>
        )}
      </div>

      {buckets.length > 0 ? (
        <div className="space-y-1.5 border-t border-border/40 pt-1.5">
          {buckets.map((bucket) => {
            const catMeta = CATEGORY_LABEL_META[bucket.kind];
            const catLabel = translate(catMeta.key, { defaultValue: isEn ? catMeta.en : catMeta.zh });
            return (
              <div key={bucket.kind} data-activity-kind={bucket.kind} className="space-y-1">
                <div className="flex items-center justify-between gap-2 text-[10px] font-medium text-muted-foreground">
                  <span>{catLabel}</span>
                  <span className="font-mono tabular-nums">{bucket.totalCount}</span>
                </div>
                <ul className="space-y-1">
                  {bucket.items.map((item) => (
                    <ActivityItemRow key={item.id} item={item} onSelectFinding={onSelectFinding} />
                  ))}
                </ul>
              </div>
            );
          })}
        </div>
      ) : (
        <p className="border-t border-border/40 pt-1.5 text-[11px] text-muted-foreground">
          {translate("agent:railAgentWaiting", {
            defaultValue: isEn ? "Waiting for action…" : "等待执行动作…",
          })}
        </p>
      )}
    </div>
  );
}

export function LiveActivityRail({
  task,
  findings,
  trace,
  treeNodes,
  isRunning,
  onSelectFinding,
  onOpenDebugTrace,
}: LiveActivityRailProps) {
  const { t: translate, i18n: activeI18n } = useTranslation();
  const locale = activeI18n.resolvedLanguage === "en" ? "en-US" : "zh-CN";
  const isEn = locale === "en-US";
  const traceState = useSyncExternalStore(
    trace.journal.subscribe,
    () => trace.journal.getSnapshot(),
  );

  const activeFindings = useMemo(() => {
    const list = (findings ?? []).filter((item) => item.critic_verdict !== "rejected_fp");
    return [...list].sort((a, b) => {
      const sevDiff =
        (SEVERITY_ORDER[a.severity?.toLowerCase()] ?? 9) -
        (SEVERITY_ORDER[b.severity?.toLowerCase()] ?? 9);
      if (sevDiff !== 0) return sevDiff;
      return Date.parse(b.created_at || "") - Date.parse(a.created_at || "");
    });
  }, [findings]);

  const findingsById = useMemo(() => {
    const map = new Map<string, (typeof activeFindings)[number]>();
    for (const item of findings ?? []) {
      map.set(item.id, item);
      if (item.candidate_id) map.set(item.candidate_id, item);
    }
    return map;
  }, [findings]);

  const roleGroups = useMemo(
    () =>
      collectRoleActivityGroups(traceState, treeNodes, findingsById, translate, {
        isTaskRunning: isRunning,
        locale,
      }),
    [traceState, treeNodes, findingsById, translate, isRunning, locale],
  );

  const phaseKey = (task.current_phase || "").toLowerCase();
  const livePhase = PHASE_LIVE_KEYS[phaseKey];
  const footerStatusText = isRunning
    ? livePhase
      ? translate(livePhase.key, { defaultValue: isEn ? livePhase.fallbackEn : livePhase.fallbackZh })
      : translate("agent:railLivePhaseRunning", { defaultValue: isEn ? "Audit in progress…" : "正在执行审计…" })
    : statusLabels[task.status] ??
      translate("agent:railStatusFinished", { defaultValue: isEn ? "Audit finished" : "审计已结束" });

  return (
    <aside
      aria-label={translate("agent:railAriaLabel", { defaultValue: isEn ? "Live activity rail" : "实时动态侧栏" })}
      className="flex min-h-0 w-full shrink-0 flex-col border-t border-border/70 bg-background lg:w-[320px] lg:border-l lg:border-t-0 xl:w-[350px]"
    >
      {/* Top: Reported findings ticker */}
      <section
        aria-label={translate("agent:railReportedAriaLabel", {
          defaultValue: isEn ? "Reported findings" : "已报出漏洞列表",
        })}
        className="flex min-h-0 max-h-[42%] shrink-0 flex-col border-b border-border/70"
      >
        <div className="flex items-center justify-between gap-2 border-b border-border/50 px-4 py-2.5">
          <h2 className="text-xs font-semibold tracking-tight text-foreground">
            {translate("agent:railReportedCount", {
              count: activeFindings.length,
              defaultValue: isEn ? `${activeFindings.length} reported` : `已报出 ${activeFindings.length} 条`,
            })}
          </h2>
          <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
            {activeFindings.length}
          </span>
        </div>

        <div className="custom-scrollbar min-h-0 flex-1 overflow-y-auto">
          {activeFindings.length > 0 ? (
            <ul className="divide-y divide-border/40">
              {activeFindings.map((item) => {
                const sevKey = (item.severity || "info").toLowerCase();
                const dotClass = SEVERITY_DOT_CLASS[sevKey] ?? SEVERITY_DOT_CLASS.info;
                const loc = compactPath(locationLabel(item.file_path, item.line_start, item.line_end), 2);
                const title = formatTitle(item.title || "") || item.vulnerability_type || item.id;
                return (
                  <li key={item.id}>
                    <button
                      type="button"
                      onClick={() => onSelectFinding(item.id)}
                      className="group flex w-full items-start gap-2.5 px-4 py-2 text-left transition-colors hover:bg-surface-hover/50 focus-visible:bg-surface-hover/60"
                    >
                      <span
                        aria-hidden="true"
                        className={cn("mt-1.5 size-1.5 shrink-0 rounded-full", dotClass)}
                      />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-xs font-medium text-foreground group-hover:text-primary">
                          {title}
                        </span>
                        {loc && (
                          <span className="mt-0.5 block truncate font-mono text-[11px] text-muted-foreground">
                            {loc}
                          </span>
                        )}
                      </span>
                      <ChevronRight
                        aria-hidden="true"
                        className="mt-1 size-3.5 shrink-0 text-muted-foreground/50 transition-transform group-hover:translate-x-0.5 group-hover:text-foreground"
                      />
                    </button>
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="px-4 py-5 text-xs text-muted-foreground">
              {translate("agent:railReportedEmpty", { defaultValue: isEn ? "No findings reported yet" : "暂未报出漏洞" })}
            </p>
          )}
        </div>
      </section>

      {/* Bottom: Role-grouped human-readable live activity with per-agent sub-groups */}
      <section
        aria-label={translate("agent:railActivityAriaLabel", {
          defaultValue: isEn ? "Live activity by role" : "按角色分组的实时动态",
        })}
        className="flex min-h-0 flex-1 flex-col"
      >
        <div className="flex items-center justify-between gap-2 border-b border-border/50 px-4 py-2.5">
          <h2 className="text-xs font-semibold tracking-tight text-foreground">
            {translate("agent:railActivityHeading", { defaultValue: isEn ? "Live activity" : "实时动态" })}
          </h2>
          <button
            type="button"
            onClick={onOpenDebugTrace}
            className="inline-flex items-center gap-1 text-[11px] font-medium text-muted-foreground transition-colors hover:text-primary"
          >
            <Terminal aria-hidden="true" className="size-3" />
            <span>{translate("agent:railOpenRawTrace", { defaultValue: isEn ? "Raw trace" : "原始执行流" })}</span>
          </button>
        </div>

        <div className="custom-scrollbar min-h-0 flex-1 overflow-y-auto px-4 py-3">
          {roleGroups.length > 0 ? (
            <div className="space-y-4">
              {roleGroups.map((group) => {
                const roleLabel = resolveRoleLabel(group.role, translate, locale);
                const roleDotClass = ROLE_META[group.role].dotClass;
                const showAgentSubGroups =
                  group.agentGroups.length > 1 ||
                  (group.role === "hunter" && group.agentGroups.length > 0);
                const runningAgentCount = group.agentGroups.filter((agent) => agent.hasRunning).length;

                return (
                  <div key={group.role} className="space-y-2">
                    <div className="flex items-center justify-between gap-2 border-b border-border/40 pb-1">
                      <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold tracking-wide text-foreground">
                        <span aria-hidden="true" className={cn("size-1.5 rounded-full", roleDotClass)} />
                        <span>{roleLabel}</span>
                      </span>
                      <span className="font-mono text-[10px] tabular-nums text-muted-foreground">
                        {showAgentSubGroups
                          ? runningAgentCount > 0 && group.agentGroups.length > 1
                            ? translate("agent:railRoleParallelRunning", {
                                running: runningAgentCount,
                                total: group.agentGroups.length,
                                defaultValue: isEn
                                  ? `${runningAgentCount}/${group.agentGroups.length} live`
                                  : `${runningAgentCount}/${group.agentGroups.length} 运行中`,
                              })
                            : group.agentGroups.length > 1
                              ? translate("agent:railRoleParallelCount", {
                                  count: group.agentGroups.length,
                                  defaultValue: isEn
                                    ? `${group.agentGroups.length} agents`
                                    : `${group.agentGroups.length} 个并行`,
                                })
                              : group.agentGroups[0].totalEvents
                          : group.items.length}
                      </span>
                    </div>

                    {showAgentSubGroups ? (
                      <div className="space-y-2">
                        {group.agentGroups.map((agentGroup) => (
                          <AgentSubGroupCard
                            key={agentGroup.agentId}
                            agentGroup={agentGroup}
                            isEn={isEn}
                            translate={translate}
                            onSelectFinding={onSelectFinding}
                          />
                        ))}
                      </div>
                    ) : (
                      <ul className="space-y-1">
                        {group.items.map((item) => (
                          <ActivityItemRow key={item.id} item={item} onSelectFinding={onSelectFinding} />
                        ))}
                      </ul>
                    )}
                  </div>
                );
              })}
            </div>
          ) : (
            <p className="py-3 text-xs text-muted-foreground">
              {translate("agent:railActivityEmpty", {
                defaultValue: isEn ? "Waiting for agent activity…" : "等待 Agent 执行动作…",
              })}
            </p>
          )}
        </div>

        {/* Subtle live bottom indicator */}
        <footer className="flex shrink-0 items-center justify-between gap-2 border-t border-border/50 px-4 py-2 text-[11px] text-muted-foreground">
          <span className="flex min-w-0 items-center gap-2">
            {isRunning ? (
              <span aria-hidden="true" className="relative flex size-2 shrink-0">
                <span className="absolute inset-0 rounded-full bg-success/70 motion-safe:animate-ping" />
                <span className="relative size-2 rounded-full bg-success" />
              </span>
            ) : (
              <span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-muted-foreground/60" />
            )}
            <span className="truncate">{footerStatusText}</span>
          </span>
          <span className="shrink-0 font-mono text-[10px] tabular-nums text-muted-foreground">
            {task.tool_calls_count} {translate("agent:tools", { defaultValue: isEn ? "tools" : "工具" })}
          </span>
        </footer>
      </section>
    </aside>
  );
}
