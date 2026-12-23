import axios from "axios";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { GitCompare, Loader2, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { issueStatusLabel } from "@/components/audit/IssueStatusMenu";
import {
  getTaskDiff,
  type DiffFindingItem,
  type DiffTaskKind,
  type TaskDiffResponse,
} from "@/shared/api/diffAndSarif";
import { cn } from "@/shared/utils/utils";

export interface BaselineTaskCandidate {
  id: string;
  label: string;
  createdAt?: string | null;
}

export interface BaselineDiffPanelProps {
  kind: DiffTaskKind;
  taskId: string;
  candidates?: BaselineTaskCandidate[];
  initialBaselineId?: string;
  className?: string;
}

type DiffTab = "new" | "fixed" | "persistent";

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"] as const;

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

function formatLocation(item: DiffFindingItem): string {
  if (!item.file_path) return "";
  if (item.line_start == null) return item.file_path;
  if (item.line_end != null && item.line_end > item.line_start) {
    return `${item.file_path}:${item.line_start}-${item.line_end}`;
  }
  return `${item.file_path}:${item.line_start}`;
}

function SeverityDots({ counts }: { counts?: Record<string, number> }) {
  if (!counts) return null;
  const entries = SEVERITY_ORDER
    .map(severity => ({ severity, count: counts[severity] ?? 0 }))
    .filter(entry => entry.count > 0);
  if (entries.length === 0) return null;
  return (
    <span className="inline-flex items-center gap-2 text-[11px] font-mono tabular-nums text-muted-foreground">
      {entries.map(({ severity, count }) => (
        <span key={severity} className="inline-flex items-center gap-1" title={`${severity}: ${count}`}>
          <span aria-hidden="true" className={cn("h-1.5 w-1.5 rounded-full", SEVERITY_DOT_CLASS[severity] ?? SEVERITY_DOT_CLASS.info)} />
          {count}
        </span>
      ))}
    </span>
  );
}

export function BaselineDiffPanel({
  kind,
  taskId,
  candidates,
  initialBaselineId = "",
  className,
}: BaselineDiffPanelProps) {
  const { t: translate } = useTranslation();
  const [selectedBaseline, setSelectedBaseline] = useState(initialBaselineId);
  const [activeTab, setActiveTab] = useState<DiffTab>("new");
  const [reloadKey, setReloadKey] = useState(0);
  const [diff, setDiff] = useState<TaskDiffResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    setSelectedBaseline(initialBaselineId);
  }, [initialBaselineId, taskId]);

  const dedupedCandidates = useMemo(() => {
    const seen = new Set<string>();
    const items: BaselineTaskCandidate[] = [];
    for (const candidate of candidates ?? []) {
      if (!candidate.id || candidate.id === taskId || seen.has(candidate.id)) continue;
      seen.add(candidate.id);
      items.push(candidate);
    }
    return items;
  }, [candidates, taskId]);

  const loadDiff = useCallback(async (signal: AbortSignal) => {
    setLoading(true);
    setError("");
    try {
      const data = await getTaskDiff(kind, taskId, selectedBaseline || undefined, signal);
      if (signal.aborted) return;
      setDiff(data);
    } catch (err) {
      if (signal.aborted || axios.isCancel(err)) return;
      setDiff(null);
      setError(err instanceof Error ? err.message : translate("audit:baselineDiffError"));
    } finally {
      if (!signal.aborted) {
        setLoading(false);
      }
    }
  }, [kind, taskId, selectedBaseline, translate]);

  useEffect(() => {
    const controller = new AbortController();
    void loadDiff(controller.signal);
    return () => controller.abort();
  }, [loadDiff, reloadKey]);

  const resolvedBaselineId = diff?.baseline_task_id ?? null;
  const baselineMatchesCandidate = resolvedBaselineId
    ? dedupedCandidates.some(item => item.id === resolvedBaselineId)
    : false;

  const tabs: Array<{
    key: DiffTab;
    label: string;
    count: number;
    marker: string;
    activeBorder: string;
    emptyText: string;
    items: DiffFindingItem[];
  }> = [
    {
      key: "new",
      label: translate("audit:diffNew"),
      count: diff?.summary.new_count ?? 0,
      marker: "+",
      activeBorder: "border-rose-500 text-foreground",
      emptyText: translate("audit:diffNoNewFindings"),
      items: diff?.new_findings ?? [],
    },
    {
      key: "fixed",
      label: translate("audit:diffFixed"),
      count: diff?.summary.fixed_count ?? 0,
      marker: "-",
      activeBorder: "border-emerald-500 text-foreground",
      emptyText: translate("audit:diffNoFixedFindings"),
      items: diff?.fixed_findings ?? [],
    },
    {
      key: "persistent",
      label: translate("audit:diffPersistent"),
      count: diff?.summary.persistent_count ?? 0,
      marker: "=",
      activeBorder: "border-primary text-foreground",
      emptyText: translate("audit:diffNoPersistentFindings"),
      items: diff?.persistent_findings ?? [],
    },
  ];

  const currentTab = tabs.find(tab => tab.key === activeTab) ?? tabs[0];

  return (
    <section
      aria-label={translate("audit:baselineDiffTitle")}
      className={cn("space-y-3 border-b border-border/60 pb-5", className)}
    >
      {/* Header & baseline selector */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <GitCompare className="h-4 w-4 text-muted-foreground" />
          <h3 className="text-xs font-semibold uppercase tracking-wider text-foreground">
            {translate("audit:baselineDiffTitle")}
          </h3>
          {resolvedBaselineId && !baselineMatchesCandidate && (
            <span className="font-mono text-[11px] text-muted-foreground">
              {translate("audit:baselineResolvedId", { id: resolvedBaselineId.slice(0, 8) })}
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label={translate("audit:baselineSelectorLabel")}
            value={selectedBaseline}
            onChange={event => setSelectedBaseline(event.target.value)}
            className="h-8 max-w-xs rounded-md border border-border bg-transparent px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <option value="">{translate("audit:baselineAutoLatest")}</option>
            {dedupedCandidates.map(candidate => (
              <option key={candidate.id} value={candidate.id}>
                {candidate.label}
              </option>
            ))}
          </select>
          <Button
            type="button"
            variant="outline"
            size="sm"
            aria-label={translate("common:refresh")}
            onClick={() => setReloadKey(prev => prev + 1)}
            disabled={loading}
            className="h-8 gap-1.5 border-border bg-transparent px-2.5 text-xs"
          >
            <RefreshCw className={cn("h-3.5 w-3.5", loading && "animate-spin")} />
            <span>{translate("common:refresh")}</span>
          </Button>
        </div>
      </div>

      {/* Loading / error / empty / diff body */}
      {loading ? (
        <div role="status" className="flex items-center gap-2 py-6 text-xs text-muted-foreground">
          <Loader2 className="h-3.5 w-3.5 animate-spin" />
          <span>{translate("audit:baselineDiffLoading")}</span>
        </div>
      ) : error ? (
        <div role="alert" className="flex flex-wrap items-center justify-between gap-2 border-y border-destructive/30 py-3 text-xs text-destructive">
          <span>
            {translate("audit:baselineDiffError")}: {error}
          </span>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setReloadKey(prev => prev + 1)}
            className="h-7 px-2.5 text-xs"
          >
            {translate("common:retry")}
          </Button>
        </div>
      ) : diff && !diff.baseline_task_id ? (
        <div className="border-t border-border/60 py-7 text-center">
          <p className="text-sm font-medium text-foreground">{translate("audit:noBaselineTitle")}</p>
          <p className="mt-1 text-xs text-muted-foreground">
            {translate("audit:noBaselineDescription", { count: diff.summary.current_total })}
          </p>
        </div>
      ) : diff ? (
        <>
          {/* Quiet 3-metric inline summary strip */}
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-y border-border/60 py-2.5 text-xs">
            <div className="flex items-center gap-2">
              <span className="font-mono font-semibold tabular-nums text-rose-700 dark:text-rose-400">
                + {diff.summary.new_count}
              </span>
              <span className="text-muted-foreground">{translate("audit:diffNew")}</span>
              <SeverityDots counts={diff.summary.by_severity_new} />
            </div>
            <div className="flex items-center gap-2">
              <span className="font-mono font-semibold tabular-nums text-emerald-700 dark:text-emerald-400">
                - {diff.summary.fixed_count}
              </span>
              <span className="text-muted-foreground">{translate("audit:diffFixed")}</span>
              <SeverityDots counts={diff.summary.by_severity_fixed} />
            </div>
            <div className="flex items-center gap-2">
              <span className="font-mono font-semibold tabular-nums text-foreground">
                = {diff.summary.persistent_count}
              </span>
              <span className="text-muted-foreground">{translate("audit:diffPersistent")}</span>
            </div>
            <div className="ml-auto flex items-center gap-2 font-mono text-[11px] tabular-nums text-muted-foreground">
              <span>{translate("audit:diffBaselineTotal")} {diff.summary.baseline_total}</span>
              <span aria-hidden="true">→</span>
              <span>{translate("audit:diffCurrentTotal")} {diff.summary.current_total}</span>
            </div>
          </div>

          {/* Underline filter tabs */}
          <div
            role="tablist"
            aria-label={translate("audit:baselineDiffTitle")}
            className="flex items-center gap-4 border-b border-border"
          >
            {tabs.map(tab => {
              const selected = tab.key === activeTab;
              return (
                <button
                  key={tab.key}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  onClick={() => setActiveTab(tab.key)}
                  className={cn(
                    "-mb-px border-b-2 border-transparent px-1 py-2 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground",
                    selected && tab.activeBorder,
                  )}
                >
                  <span>{tab.label}</span>
                  <span className="ml-1.5 font-mono tabular-nums text-muted-foreground">{tab.count}</span>
                </button>
              );
            })}
          </div>

          {/* Open divide-y list rows */}
          <div role="tabpanel">
            {currentTab.items.length === 0 ? (
              <p className="py-6 text-center text-xs text-muted-foreground">{currentTab.emptyText}</p>
            ) : (
              <ul className="divide-y divide-border/60">
                {currentTab.items.map(item => {
                  const severity = (item.severity || "info").toLowerCase();
                  const dotClass = SEVERITY_DOT_CLASS[severity] ?? SEVERITY_DOT_CLASS.info;
                  const textClass = SEVERITY_TEXT_CLASS[severity] ?? SEVERITY_TEXT_CLASS.info;
                  const location = formatLocation(item);
                  const markerClass =
                    activeTab === "new"
                      ? "text-rose-700 dark:text-rose-400"
                      : activeTab === "fixed"
                        ? "text-emerald-700 dark:text-emerald-400"
                        : "text-muted-foreground";
                  const meta = [item.cwe_id, item.category].filter(Boolean).join(" · ");

                  return (
                    <li key={`${activeTab}-${item.fingerprint}-${item.id}`} className="flex items-start justify-between gap-4 py-3">
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className={cn("font-mono text-xs font-semibold", markerClass)} aria-hidden="true">
                            {currentTab.marker}
                          </span>
                          <span className={cn("inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide", textClass)}>
                            <span aria-hidden="true" className={cn("h-1.5 w-1.5 rounded-full", dotClass)} />
                            {severity}
                          </span>
                          <span className="break-words text-sm font-medium text-foreground">
                            {item.title || translate("audit:diffUntitledFinding")}
                          </span>
                        </div>
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 pl-4 text-xs text-muted-foreground">
                          {location && <span className="break-all font-mono">{location}</span>}
                          {location && meta && <span aria-hidden="true">·</span>}
                          {meta && <span className="font-mono text-[11px]">{meta}</span>}
                        </div>
                      </div>
                      {item.status && (
                        <span className="shrink-0 text-xs text-muted-foreground">
                          {issueStatusLabel(item.status)}
                        </span>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </>
      ) : null}
    </section>
  );
}
