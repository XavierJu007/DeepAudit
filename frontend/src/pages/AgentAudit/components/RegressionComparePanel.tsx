import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertCircle,
  CheckCircle2,
  FileCode2,
  GitBranch,
  GitCompare,
  History,
  Layers,
  Loader2,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ThemedSelect } from "@/components/ui/ThemedSelect";
import {
  compareAgentTasks,
  getAgentTasks,
  listProjectRegressions,
  type AgentTask,
  type RegressionComparisonItem,
  type RegressionSnapshotSummary,
  type TaskComparisonResponse,
  type VerificationTier,
} from "@/shared/api/agentTasks";
import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";
import { cn } from "@/shared/utils/utils";
import { formatTitle } from "../utils";
import { locationLabel, statusLabels, tierLabel } from "../workbench";
import { Severity } from "./WorkbenchUI";

export type RegressionLifecycleBucket = "new" | "fixed" | "persisted" | "reopened";

export interface RegressionComparePanelProps {
  taskId: string;
  projectId: string;
  onSelectFinding?: (findingId: string) => void;
  onOpenSource?: (target: SourceLocationTarget) => void;
}

interface BaselineOption {
  id: string;
  label: string;
}

const VERIFICATION_TIERS = new Set<string>([
  "tier_a_live_verified",
  "tier_a_poc",
  "tier_b_script",
  "tier_c_static",
  "legacy_verified",
  "unreproducible",
  "unverified",
]);

function isVerificationTier(value: string): value is VerificationTier {
  return VERIFICATION_TIERS.has(value);
}

function shortTaskId(id: string): string {
  return id.length > 10 ? `${id.slice(0, 8)}…` : id;
}

function formatSnapshotTime(iso: string): string {
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) return iso;
  return new Date(parsed).toLocaleString();
}

function buildBaselineLabel(task: AgentTask): string {
  const title = formatTitle(task.name || "") || shortTaskId(task.id);
  const sha = task.commit_sha ? ` (${task.commit_sha.slice(0, 7)})` : "";
  return `${title}${sha}`;
}

export function RegressionComparePanel({
  taskId,
  projectId,
  onSelectFinding,
  onOpenSource,
}: RegressionComparePanelProps) {
  const { t: translate } = useTranslation();
  const [tasks, setTasks] = useState<AgentTask[]>([]);
  const [snapshots, setSnapshots] = useState<RegressionSnapshotSummary[]>([]);
  const [loadingMeta, setLoadingMeta] = useState(true);
  const [selectedBaselineId, setSelectedBaselineId] = useState<string>("");
  const [manualBaselineId, setManualBaselineId] = useState<string>("");
  const [comparison, setComparison] = useState<TaskComparisonResponse | null>(null);
  const [loadingCompare, setLoadingCompare] = useState(false);
  const [compareError, setCompareError] = useState<string | null>(null);
  const [activeBucket, setActiveBucket] = useState<RegressionLifecycleBucket>("new");
  const [reloadNonce, setReloadNonce] = useState(0);

  // Load candidate baseline tasks and historical regression snapshots for this project.
  useEffect(() => {
    if (!projectId) {
      setTasks([]);
      setSnapshots([]);
      setLoadingMeta(false);
      return;
    }

    const controller = new AbortController();
    setLoadingMeta(true);

    Promise.allSettled([
      getAgentTasks({ project_id: projectId, limit: 50 }),
      listProjectRegressions(projectId, controller.signal),
    ]).then(([tasksResult, regressionsResult]) => {
      if (controller.signal.aborted) return;

      const loadedTasks =
        tasksResult.status === "fulfilled" && Array.isArray(tasksResult.value)
          ? tasksResult.value.filter((item) => item.id !== taskId)
          : [];
      const loadedSnapshots =
        regressionsResult.status === "fulfilled" &&
        Array.isArray(regressionsResult.value?.items)
          ? regressionsResult.value.items
          : [];

      setTasks(loadedTasks);
      setSnapshots(loadedSnapshots);
      setSelectedBaselineId((prev) => {
        if (prev && prev !== taskId) return prev;
        const matchingSnapshot = loadedSnapshots.find(
          (snap) => snap.target_task_id === taskId && snap.base_task_id !== taskId,
        );
        if (matchingSnapshot) return matchingSnapshot.base_task_id;
        const anySnapshot = loadedSnapshots.find((snap) => snap.base_task_id !== taskId);
        if (anySnapshot) return anySnapshot.base_task_id;
        return loadedTasks[0]?.id ?? "";
      });
      setLoadingMeta(false);
    });

    return () => controller.abort();
  }, [projectId, taskId]);

  const baselineOptions = useMemo<BaselineOption[]>(() => {
    const byId = new Map<string, BaselineOption>();
    for (const item of tasks) {
      if (item.id === taskId) continue;
      byId.set(item.id, { id: item.id, label: buildBaselineLabel(item) });
    }
    for (const snap of snapshots) {
      if (snap.base_task_id !== taskId && !byId.has(snap.base_task_id)) {
        byId.set(snap.base_task_id, {
          id: snap.base_task_id,
          label: shortTaskId(snap.base_task_id),
        });
      }
    }
    if (selectedBaselineId && selectedBaselineId !== taskId && !byId.has(selectedBaselineId)) {
      byId.set(selectedBaselineId, {
        id: selectedBaselineId,
        label: shortTaskId(selectedBaselineId),
      });
    }
    return Array.from(byId.values());
  }, [tasks, snapshots, selectedBaselineId, taskId]);

  // Fetch comparison whenever selectedBaselineId changes (or user retries).
  useEffect(() => {
    const baseId = selectedBaselineId.trim();
    if (!taskId || !baseId || baseId === taskId) {
      setComparison(null);
      setCompareError(null);
      setLoadingCompare(false);
      return;
    }

    const controller = new AbortController();
    setLoadingCompare(true);
    setCompareError(null);

    compareAgentTasks(taskId, baseId, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return;
        setComparison(res);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        const message =
          err instanceof Error && err.message.trim()
            ? err.message
            : translate("agent:compareLoadFailed", {
                defaultValue: "Failed to load regression comparison",
              });
        setCompareError(message);
        setComparison(null);
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoadingCompare(false);
        }
      });

    return () => controller.abort();
  }, [taskId, selectedBaselineId, reloadNonce, translate]);

  const handleManualSubmit = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      const trimmed = manualBaselineId.trim();
      if (!trimmed || trimmed === taskId) return;
      if (trimmed === selectedBaselineId) {
        setReloadNonce((n) => n + 1);
      } else {
        setSelectedBaselineId(trimmed);
      }
    },
    [manualBaselineId, selectedBaselineId, taskId],
  );

  const handleRefresh = useCallback(() => {
    if (!selectedBaselineId) return;
    setReloadNonce((n) => n + 1);
  }, [selectedBaselineId]);

  const tabs = useMemo(
    () => [
      {
        key: "new" as const,
        label: translate("agent:compareTabNew", { defaultValue: "New" }),
        count: comparison?.summary.new_count ?? 0,
        tone: "text-severity-critical",
      },
      {
        key: "fixed" as const,
        label: translate("agent:compareTabFixed", { defaultValue: "Fixed" }),
        count: comparison?.summary.fixed_count ?? 0,
        tone: "text-success",
      },
      {
        key: "persisted" as const,
        label: translate("agent:compareTabPersisted", { defaultValue: "Persisted" }),
        count: comparison?.summary.persisted_count ?? 0,
        tone: "text-warning",
      },
      {
        key: "reopened" as const,
        label: translate("agent:compareTabReopened", { defaultValue: "Reopened" }),
        count: comparison?.summary.reopened_count ?? 0,
        tone: "text-severity-high",
      },
    ],
    [comparison, translate],
  );

  const activeItems: RegressionComparisonItem[] = useMemo(() => {
    if (!comparison) return [];
    const list = comparison[activeBucket];
    return Array.isArray(list) ? list : [];
  }, [comparison, activeBucket]);

  const kpis = comparison
    ? [
        {
          key: "new",
          label: translate("agent:compareKpiNew", { defaultValue: "New" }),
          value: comparison.summary.new_count,
          valueClass:
            comparison.summary.new_count > 0 ? "text-severity-critical" : "text-foreground",
        },
        {
          key: "fixed",
          label: translate("agent:compareKpiFixed", { defaultValue: "Fixed" }),
          value: comparison.summary.fixed_count,
          valueClass: comparison.summary.fixed_count > 0 ? "text-success" : "text-foreground",
        },
        {
          key: "persisted",
          label: translate("agent:compareKpiPersisted", { defaultValue: "Persisted" }),
          value: comparison.summary.persisted_count,
          valueClass:
            comparison.summary.persisted_count > 0 ? "text-warning" : "text-foreground",
        },
        {
          key: "reopened",
          label: translate("agent:compareKpiReopened", { defaultValue: "Reopened" }),
          value: comparison.summary.reopened_count,
          valueClass:
            comparison.summary.reopened_count > 0 ? "text-severity-high" : "text-foreground",
        },
        {
          key: "verified_patches",
          label: translate("agent:compareKpiVerifiedPatches", {
            defaultValue: "Verified Patches",
          }),
          value: comparison.summary.verified_patch_count,
          valueClass:
            comparison.summary.verified_patch_count > 0 ? "text-success" : "text-foreground",
        },
        {
          key: "reused_slices",
          label: translate("agent:compareKpiReusedSlices", { defaultValue: "Reused Slices" }),
          value: comparison.summary.reused_slices,
          caption:
            comparison.summary.impacted_slices > 0
              ? translate("agent:compareImpactedSlicesCaption", {
                  count: comparison.summary.impacted_slices,
                  defaultValue: "{{count}} impacted",
                })
              : undefined,
          valueClass: comparison.summary.reused_slices > 0 ? "text-primary" : "text-foreground",
        },
      ]
    : [];

  return (
    <section
      data-regression-compare-panel=""
      aria-label={translate("agent:compareDrawerTitle", {
        defaultValue: "Regression Compare Workbench",
      })}
      className="space-y-4 text-xs"
    >
      {/* Baseline Selector Toolbar */}
      <div className="flex flex-col gap-2.5 border-b border-border/60 pb-3.5 sm:flex-row sm:flex-wrap sm:items-end">
        <div className="min-w-[12rem] flex-1 space-y-1">
          <label
            htmlFor="regression-baseline-select"
            className="flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground"
          >
            <GitCompare className="size-3.5 text-primary" />
            <span>
              {translate("agent:compareBaselineLabel", { defaultValue: "Baseline Task" })}
            </span>
          </label>
          {baselineOptions.length > 0 ? (
            <ThemedSelect
              ariaLabel={translate("agent:compareBaselineLabel", {
                defaultValue: "Baseline Task",
              })}
              value={selectedBaselineId}
              onValueChange={setSelectedBaselineId}
              triggerClassName="h-8 w-full text-xs font-mono"
              options={baselineOptions.map((opt) => ({
                value: opt.id,
                label: opt.label,
              }))}
            />
          ) : (
            <div
              id="regression-baseline-select"
              className="flex h-8 items-center rounded border border-border/60 bg-surface-sunken px-2.5 text-[11px] text-muted-foreground"
            >
              {loadingMeta
                ? translate("agent:compareLoading", { defaultValue: "Loading comparison…" })
                : translate("agent:compareBaselinePlaceholder", {
                    defaultValue: "Select a baseline task",
                  })}
            </div>
          )}
        </div>

        <form onSubmit={handleManualSubmit} className="flex min-w-0 flex-1 items-end gap-1.5">
          <Input
            type="text"
            value={manualBaselineId}
            onChange={(event) => setManualBaselineId(event.target.value)}
            aria-label={translate("agent:compareManualPlaceholder", {
              defaultValue: "Or paste baseline task ID",
            })}
            placeholder={translate("agent:compareManualPlaceholder", {
              defaultValue: "Or paste baseline task ID",
            })}
            className="h-8 flex-1 font-mono text-xs"
          />
          <Button
            type="submit"
            size="sm"
            variant="outline"
            disabled={!manualBaselineId.trim() || manualBaselineId.trim() === taskId || loadingCompare}
            className="h-8 shrink-0 px-2.5 text-xs"
          >
            {translate("agent:compareRunAction", { defaultValue: "Compare" })}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={!selectedBaselineId || loadingCompare}
            onClick={handleRefresh}
            aria-label={translate("agent:compareRefreshAction", { defaultValue: "Refresh" })}
            className="h-8 w-8 shrink-0 p-0"
          >
            <RefreshCw className={cn("size-3.5", loadingCompare && "motion-safe:animate-spin")} />
          </Button>
        </form>
      </div>

      {/* Recent Snapshot History Pills */}
      {snapshots.length > 0 && (
        <div className="space-y-1.5">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
            <History className="size-3.5" />
            <span>
              {translate("agent:compareSnapshotsTitle", { defaultValue: "Recent Snapshots" })}
            </span>
          </div>
          <div className="custom-scrollbar flex items-center gap-1.5 overflow-x-auto pb-1">
            {snapshots.slice(0, 8).map((snap) => {
              const isSelected = snap.base_task_id === selectedBaselineId;
              return (
                <button
                  key={snap.id}
                  type="button"
                  onClick={() => setSelectedBaselineId(snap.base_task_id)}
                  title={`${snap.base_task_id} · ${formatSnapshotTime(snap.created_at)}`}
                  className={cn(
                    "inline-flex shrink-0 items-center gap-2 rounded border px-2 py-1 font-mono text-[11px] transition-colors",
                    isSelected
                      ? "border-primary/60 bg-primary/10 text-foreground"
                      : "border-border/60 bg-background/60 text-muted-foreground hover:border-border-strong hover:text-foreground",
                  )}
                >
                  <GitBranch className="size-3 text-primary" />
                  <span>{shortTaskId(snap.base_task_id)}</span>
                  <span className="text-[10px] tabular-nums opacity-85">
                    {translate("agent:compareSnapshotMeta", {
                      newCount: snap.new_count,
                      fixedCount: snap.fixed_count,
                      reopenedCount: snap.reopened_count,
                      defaultValue: "+{{newCount}} / -{{fixedCount}} / {{reopenedCount}} reopened",
                    })}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* States: Loading / Error / Empty / Result */}
      {loadingCompare ? (
        <div
          role="status"
          className="flex items-center gap-2 py-8 text-xs text-muted-foreground"
        >
          <Loader2 className="size-4 text-primary motion-safe:animate-spin" />
          <span>{translate("agent:compareLoading", { defaultValue: "Loading comparison…" })}</span>
        </div>
      ) : compareError ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 border-l-2 border-destructive bg-destructive/5 px-3 py-2.5 text-xs text-destructive"
        >
          <span className="inline-flex min-w-0 items-center gap-2">
            <AlertCircle className="size-4 shrink-0" />
            <span className="break-words">{compareError}</span>
          </span>
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={handleRefresh}
            className="h-7 border-destructive/40 px-2.5 text-xs text-destructive hover:bg-destructive/10"
          >
            {translate("agent:compareRetry", { defaultValue: "Retry" })}
          </Button>
        </div>
      ) : !comparison ? (
        <div className="border-y border-border/60 py-8 text-center text-xs text-muted-foreground">
          {baselineOptions.length === 0 && !loadingMeta
            ? translate("agent:compareNoBaselines", {
                defaultValue:
                  "No earlier tasks found for this project. Paste a baseline task ID to compare.",
              })
            : translate("agent:compareEmptySelection", {
                defaultValue: "Select or enter a baseline task to compare regressions.",
              })}
        </div>
      ) : (
        <div className="space-y-4">
          <p className="font-mono text-[11px] text-muted-foreground">
            {translate("agent:compareVsBaseline", {
              target: shortTaskId(comparison.target_task_id),
              base: shortTaskId(comparison.base_task_id),
              defaultValue: "Target {{target}} vs Baseline {{base}}",
            })}
          </p>

          {/* 6-KPI Strip */}
          <dl
            data-regression-kpis=""
            className="grid grid-cols-2 divide-y divide-border/50 border-y border-border/60 sm:grid-cols-3 lg:grid-cols-6 sm:divide-x sm:divide-y-0"
          >
            {kpis.map((kpi) => (
              <div key={kpi.key} data-regression-kpi={kpi.key} className="px-3 py-2.5 first:pl-1 last:pr-1">
                <dt className="truncate text-[11px] text-muted-foreground">{kpi.label}</dt>
                <dd className={cn("mt-0.5 font-mono text-xl font-semibold tabular-nums", kpi.valueClass)}>
                  {kpi.value}
                </dd>
                {kpi.caption && (
                  <p className="mt-0.5 font-mono text-[10px] tabular-nums text-muted-foreground">
                    {kpi.caption}
                  </p>
                )}
              </div>
            ))}
          </dl>

          {/* Lifecycle Filter Tabs */}
          <div
            role="tablist"
            aria-label={translate("agent:compareDrawerTitle", {
              defaultValue: "Regression Compare Workbench",
            })}
            className="flex flex-wrap items-center gap-4 border-b border-border/60"
          >
            {tabs.map((item) => {
              const active = activeBucket === item.key;
              return (
                <button
                  key={item.key}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  data-lifecycle-tab={item.key}
                  onClick={() => setActiveBucket(item.key)}
                  className={cn(
                    "-mb-px inline-flex items-center gap-1.5 border-b-2 pb-2 text-xs font-medium transition-colors",
                    active
                      ? "border-primary text-foreground"
                      : "border-transparent text-muted-foreground hover:text-foreground",
                  )}
                >
                  <span>{item.label}</span>
                  <span className={cn("font-mono text-[11px] tabular-nums", item.tone)}>
                    {item.count}
                  </span>
                </button>
              );
            })}
          </div>

          {/* Items List */}
          {activeItems.length === 0 ? (
            <div className="py-6 text-center text-xs text-muted-foreground">
              {translate("agent:compareEmptyBucket", {
                defaultValue: "No findings in this lifecycle bucket.",
              })}
            </div>
          ) : (
            <ul className="divide-y divide-border/50 border-b border-border/60">
              {activeItems.map((item) => {
                const loc = locationLabel(item.file_path ?? null, item.line_start ?? null, null);
                return (
                  <li
                    key={`${activeBucket}-${item.fingerprint}-${item.id}`}
                    data-regression-item={item.id}
                    className="flex flex-col gap-2 py-2.5 sm:flex-row sm:items-start sm:justify-between"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Severity value={item.severity} />
                        <span className="font-medium text-foreground">{item.title}</span>
                        {item.cwe_id && (
                          <span className="rounded border border-border/70 bg-surface-sunken px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                            {item.cwe_id}
                          </span>
                        )}
                        {item.has_verified_patch && (
                          <span
                            data-verified-patch-badge=""
                            className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700 dark:text-emerald-300"
                          >
                            <CheckCircle2 aria-hidden="true" className="size-3" />
                            {translate("agent:compareVerifiedPatchBadge", {
                              defaultValue: "Verified Patch",
                            })}
                          </span>
                        )}
                        {item.inherited_from_task_id && (
                          <span
                            data-inherited-slice-badge={item.inherited_from_task_id}
                            className="inline-flex items-center gap-1 rounded border border-primary/35 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-primary"
                          >
                            <Layers aria-hidden="true" className="size-3" />
                            {translate("agent:compareInheritedSliceBadge", {
                              taskId: shortTaskId(item.inherited_from_task_id),
                              defaultValue: "Inherited {{taskId}}",
                            })}
                          </span>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-muted-foreground">
                        <span>{item.vulnerability_type}</span>
                        {loc &&
                          (item.file_path && onOpenSource ? (
                            <button
                              type="button"
                              aria-label={translate("agent:compareOpenSource", {
                                location: loc,
                                defaultValue: "Open {{location}}",
                              })}
                              onClick={() =>
                                onOpenSource({
                                  filePath: item.file_path!,
                                  lineStart: item.line_start ?? undefined,
                                  lineEnd: item.line_start ?? undefined,
                                })
                              }
                              className="inline-flex items-center gap-1 text-primary underline-offset-2 hover:underline"
                            >
                              <FileCode2 className="size-3 shrink-0" />
                              <span>{loc}</span>
                            </button>
                          ) : (
                            <span>{loc}</span>
                          ))}
                        {item.verification_tier && (
                          <span>
                            {isVerificationTier(item.verification_tier)
                              ? tierLabel(item.verification_tier)
                              : item.verification_tier}
                          </span>
                        )}
                        {item.status && (
                          <span>{statusLabels[item.status] ?? item.status}</span>
                        )}
                      </div>
                    </div>

                    {onSelectFinding && (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        onClick={() => onSelectFinding(item.id)}
                        className="h-7 shrink-0 gap-1 self-start px-2.5 text-[11px]"
                      >
                        <ShieldCheck className="size-3" />
                        <span>
                          {translate("agent:compareViewFinding", {
                            defaultValue: "View finding",
                          })}
                        </span>
                      </Button>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}

export default RegressionComparePanel;
