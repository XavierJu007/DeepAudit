import axios from "axios";
import { ChevronDown, GitCompare, Loader2 } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { ThemedSelect } from "@/components/ui/ThemedSelect";
import { getAgentTasks } from "@/shared/api/agentTasks";
import { getTaskDiff } from "@/shared/api/diffAndSarif";
import { cn } from "@/shared/utils/utils";
import { DriftDetailSection, DriftKpiStrip } from "./attack-surface-drift/DriftDetailViews";
import { computeClientFindingDrift, resolveFindingDrift } from "./attack-surface-drift/findingDrift";
import { computeAttackSurfaceDrift } from "./attack-surface-drift/surfaceDrift";
import type {
  AttackSurfaceDriftPanelProps,
  DriftBaselineCandidate,
  DriftDetailTab,
  DriftTabItem,
  ExtendedTaskDiffResponse,
} from "./attack-surface-drift/types";
import { candidateDisplayLabel } from "./attack-surface-drift/utils";

export type {
  AttackSurfaceDriftPanelProps,
  AttackSurfaceDriftResult,
  AuthProtectionRecord,
  ClientFindingDriftResult,
  DriftBaselineCandidate,
  ExposedRouteRecord,
} from "./attack-surface-drift/types";
export { computeAttackSurfaceDrift } from "./attack-surface-drift/surfaceDrift";
export { computeClientFindingDrift } from "./attack-surface-drift/findingDrift";

export function AttackSurfaceDriftPanel({
  projectId,
  task,
  baselineCandidates,
  defaultExpanded,
  className,
}: AttackSurfaceDriftPanelProps) {
  const { t: translate } = useTranslation();
  const resolvedProjectId = projectId ?? task.project_id;
  const hasExternalCandidates = Array.isArray(baselineCandidates) && baselineCandidates.length > 0;
  const [expanded, setExpanded] = useState<boolean>(
    defaultExpanded ?? (hasExternalCandidates || !resolvedProjectId),
  );
  const [fetchedCandidates, setFetchedCandidates] = useState<DriftBaselineCandidate[]>([]);
  const [loadingCandidates, setLoadingCandidates] = useState(false);
  const [selectedBaselineId, setSelectedBaselineId] = useState<string>("");
  const [apiDiff, setApiDiff] = useState<ExtendedTaskDiffResponse | null>(null);
  const [loadingDiff, setLoadingDiff] = useState(false);
  const [apiFailed, setApiFailed] = useState(false);
  const [apiError, setApiError] = useState("");
  const [activeTab, setActiveTab] = useState<DriftDetailTab>("newRoutes");
  const [userPickedTab, setUserPickedTab] = useState(false);

  // Lazy-fetch same-project tasks when expanded and caller did not supply candidates
  useEffect(() => {
    if (!expanded || hasExternalCandidates || !resolvedProjectId) return;
    let cancelled = false;
    setLoadingCandidates(true);
    getAgentTasks({ project_id: resolvedProjectId, limit: 20 })
      .then((tasks) => {
        if (cancelled) return;
        const normalized: DriftBaselineCandidate[] = (Array.isArray(tasks) ? tasks : [])
          .filter((item) => item.id && item.id !== task.id)
          .map((item) => ({
            id: item.id,
            name: item.name,
            status: item.status,
            created_at: item.created_at,
            repo_stats: item.repo_stats,
            attack_surface_summary: item.attack_surface_summary,
            findings_count: item.findings_count,
          }));
        setFetchedCandidates(normalized);
      })
      .catch(() => {
        if (!cancelled) setFetchedCandidates([]);
      })
      .finally(() => {
        if (!cancelled) setLoadingCandidates(false);
      });
    return () => {
      cancelled = true;
    };
  }, [expanded, hasExternalCandidates, resolvedProjectId, task.id]);

  const dedupedCandidates = useMemo(() => {
    const raw = hasExternalCandidates ? baselineCandidates! : fetchedCandidates;
    const seen = new Set<string>();
    const list: DriftBaselineCandidate[] = [];
    for (const item of raw) {
      if (!item?.id || item.id === task.id || seen.has(item.id)) continue;
      seen.add(item.id);
      list.push(item);
    }
    return list;
  }, [hasExternalCandidates, baselineCandidates, fetchedCandidates, task.id]);

  // Keep selected baseline synced to available candidates
  useEffect(() => {
    if (dedupedCandidates.length === 0) {
      setSelectedBaselineId("");
      return;
    }
    if (selectedBaselineId && dedupedCandidates.some((c) => c.id === selectedBaselineId)) {
      return;
    }
    const preferred =
      dedupedCandidates.find((c) => (c.status ?? "").toLowerCase() === "completed") ??
      dedupedCandidates[0];
    setSelectedBaselineId(preferred.id);
  }, [dedupedCandidates, selectedBaselineId]);

  const selectedCandidate = useMemo(
    () => dedupedCandidates.find((c) => c.id === selectedBaselineId) ?? null,
    [dedupedCandidates, selectedBaselineId],
  );

  // Fetch server-side finding diff via shared diffAndSarif API
  const fetchDiff = useCallback(
    async (baselineId: string, signal: AbortSignal) => {
      setLoadingDiff(true);
      setApiFailed(false);
      setApiError("");
      try {
        const res = (await getTaskDiff(
          "agent",
          task.id,
          baselineId,
          signal,
        )) as ExtendedTaskDiffResponse;
        if (signal.aborted) return;
        setApiDiff(res);
      } catch (err) {
        if (signal.aborted || axios.isCancel(err)) return;
        setApiDiff(null);
        setApiFailed(true);
        setApiError(err instanceof Error ? err.message : "");
      } finally {
        if (!signal.aborted) setLoadingDiff(false);
      }
    },
    [task.id],
  );

  useEffect(() => {
    if (!expanded || !selectedBaselineId) {
      setApiDiff(null);
      setApiFailed(false);
      return;
    }
    setUserPickedTab(false);
    const controller = new AbortController();
    void fetchDiff(selectedBaselineId, controller.signal);
    return () => controller.abort();
  }, [expanded, selectedBaselineId, fetchDiff]);

  const surfaceDrift = useMemo(
    () => computeAttackSurfaceDrift(selectedCandidate, task),
    [selectedCandidate, task],
  );

  const clientFindingDrift = useMemo(
    () => computeClientFindingDrift(selectedCandidate, task),
    [selectedCandidate, task],
  );

  const findingDrift = useMemo(
    () => resolveFindingDrift(apiDiff, selectedCandidate?.repo_stats, clientFindingDrift),
    [apiDiff, selectedCandidate?.repo_stats, clientFindingDrift],
  );

  const hasAnySnapshotData =
    surfaceDrift.hasRouteData || surfaceDrift.hasDefenseData || findingDrift.hasData;

  const tabs: DriftTabItem[] = useMemo(
    () => [
      {
        key: "newRoutes",
        label: translate("agent:driftTabNewRoutes", { defaultValue: "新增入口" }),
        count: surfaceDrift.newExposedRoutes.length,
        activeBorder: "border-severity-high text-foreground",
      },
      {
        key: "removedAuth",
        label: translate("agent:driftTabRemovedAuth", { defaultValue: "移除鉴权" }),
        count: surfaceDrift.removedAuthProtections.length,
        activeBorder: "border-severity-critical text-foreground",
      },
      {
        key: "newFindings",
        label: translate("agent:driftTabNewFindings", { defaultValue: "新增" }),
        count: findingDrift.newFindings.length,
        activeBorder: "border-severity-critical text-foreground",
      },
      {
        key: "fixedFindings",
        label: translate("agent:driftTabFixedFindings", { defaultValue: "已修复" }),
        count: findingDrift.fixedFindings.length,
        activeBorder: "border-success text-foreground",
      },
      {
        key: "regressedFindings",
        label: translate("agent:driftTabRegressedFindings", { defaultValue: "回归" }),
        count: findingDrift.regressedFindings.length,
        activeBorder: "border-warning text-foreground",
      },
    ],
    [
      translate,
      surfaceDrift.newExposedRoutes.length,
      surfaceDrift.removedAuthProtections.length,
      findingDrift.newFindings.length,
      findingDrift.fixedFindings.length,
      findingDrift.regressedFindings.length,
    ],
  );

  // Pick the highest-signal non-empty tab automatically when data loads
  useEffect(() => {
    if (userPickedTab) return;
    const priority: DriftDetailTab[] = [
      "removedAuth",
      "newRoutes",
      "regressedFindings",
      "newFindings",
      "fixedFindings",
    ];
    const firstNonEmpty = priority.find((key) => {
      const match = tabs.find((t) => t.key === key);
      return (match?.count ?? 0) > 0;
    });
    if (firstNonEmpty) setActiveTab(firstNonEmpty);
  }, [tabs, userPickedTab]);

  return (
    <section
      aria-label={translate("agent:driftPanelTitle", { defaultValue: "攻击面漂移与跨轮次对比" })}
      className={cn("space-y-4 border-b border-border/60 pb-5", className)}
    >
      {/* Header row */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <GitCompare className="size-4 shrink-0 text-primary" />
            <h3 className="text-sm font-semibold text-foreground">
              {translate("agent:driftPanelTitle", { defaultValue: "攻击面漂移与跨轮次对比" })}
            </h3>
            {expanded && selectedCandidate && hasAnySnapshotData && (
              <span className="font-mono text-[11px] text-muted-foreground">
                {findingDrift.source === "api"
                  ? translate("agent:driftSourceApi", { defaultValue: "服务端 Diff" })
                  : translate("agent:driftSourceClientFallback", { defaultValue: "本地快照对比" })}
              </span>
            )}
          </div>
          {!expanded && (
            <p className="text-xs text-muted-foreground">
              {translate("agent:driftPanelSubtitle", {
                defaultValue: "对比同项目历史审计的新增暴露入口、移除的权限保护与漏洞变化",
              })}
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {expanded && dedupedCandidates.length > 0 && (
            <ThemedSelect
              ariaLabel={translate("agent:driftBaselineLabel", { defaultValue: "对比基线任务" })}
              value={selectedBaselineId}
              onValueChange={setSelectedBaselineId}
              triggerClassName="h-8 w-auto min-w-[11rem] max-w-xs px-2.5 text-xs font-sans"
              options={dedupedCandidates.map((candidate) => ({
                value: candidate.id,
                label: candidateDisplayLabel(candidate),
              }))}
            />
          )}

          <button
            type="button"
            aria-expanded={expanded}
            onClick={() => setExpanded((prev) => !prev)}
            className="inline-flex h-8 items-center gap-1.5 border border-border/70 bg-transparent px-2.5 text-xs font-medium text-muted-foreground transition-colors hover:border-primary/60 hover:text-foreground"
          >
            <span>
              {expanded
                ? translate("agent:driftCollapseCompare", { defaultValue: "收起对比" })
                : translate("agent:driftExpandCompare", { defaultValue: "展开对比" })}
            </span>
            <ChevronDown className={cn("size-3.5 transition-transform", expanded && "rotate-180")} />
          </button>
        </div>
      </div>

      {/* Expanded comparison body */}
      {expanded && (
        <div className="space-y-4">
          {loadingCandidates ? (
            <div role="status" className="flex items-center gap-2 py-4 text-xs text-muted-foreground">
              <Loader2 className="size-3.5 motion-safe:animate-spin" />
              <span>
                {translate("agent:driftLoadingTasks", { defaultValue: "正在加载同项目历史任务…" })}
              </span>
            </div>
          ) : dedupedCandidates.length === 0 ? (
            <p className="border-y border-border/50 py-5 text-center text-xs text-muted-foreground">
              {translate("agent:driftNoCandidates", {
                defaultValue: "当前项目暂无其他历史审计任务可供对比。",
              })}
            </p>
          ) : loadingDiff && !hasAnySnapshotData ? (
            <div role="status" className="flex items-center gap-2 py-4 text-xs text-muted-foreground">
              <Loader2 className="size-3.5 motion-safe:animate-spin" />
              <span>
                {translate("agent:driftLoadingDiff", {
                  defaultValue: "正在计算攻击面漂移与漏洞差异…",
                })}
              </span>
            </div>
          ) : apiFailed && !hasAnySnapshotData ? (
            <div
              role="alert"
              className="flex flex-wrap items-center justify-between gap-2 border-y border-destructive/30 py-3 text-xs text-destructive"
            >
              <span>
                {translate("agent:driftDiffErrorOnly", { defaultValue: "无法加载基线对比数据" })}
                {apiError ? `: ${apiError}` : ""}
              </span>
            </div>
          ) : (
            <>
              {apiFailed && hasAnySnapshotData && (
                <p className="border-l-2 border-warning/70 pl-2.5 text-xs text-muted-foreground">
                  {translate("agent:driftDiffLoadError", {
                    defaultValue: "服务端漏洞差异暂不可用，已回退本地快照对比。",
                  })}
                </p>
              )}

              <DriftKpiStrip surfaceDrift={surfaceDrift} findingDrift={findingDrift} />

              {!surfaceDrift.hasRouteData && !surfaceDrift.hasDefenseData && findingDrift.hasData && (
                <p className="text-[11px] text-muted-foreground">
                  {translate("agent:driftNoRouteData", {
                    defaultValue: "所选基线或当前任务缺少路由/防御快照，仅展示漏洞差异。",
                  })}
                </p>
              )}

              <DriftDetailSection
                tabs={tabs}
                activeTab={activeTab}
                onSelectTab={(tab) => {
                  setActiveTab(tab);
                  setUserPickedTab(true);
                }}
                surfaceDrift={surfaceDrift}
                findingDrift={findingDrift}
              />
            </>
          )}
        </div>
      )}
    </section>
  );
}
