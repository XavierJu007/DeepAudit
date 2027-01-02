import { CheckCircle2, FileCode2, Layers, ShieldCheck } from "lucide-react";
import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import type {
  RegressionComparisonItem,
  TaskComparisonResponse,
} from "@/shared/api/agentTasks";
import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";
import { cn } from "@/shared/utils/utils";
import { locationLabel, statusLabels, tierLabel } from "../../workbench";
import { Severity } from "../WorkbenchUI";
import { isVerificationTier, shortTaskId } from "./helpers";
import type { RegressionLifecycleBucket } from "./types";

export interface ComparisonFindingsSectionProps {
  summary: TaskComparisonResponse["summary"];
  activeBucket: RegressionLifecycleBucket;
  onBucketChange: (bucket: RegressionLifecycleBucket) => void;
  activeItems: RegressionComparisonItem[];
  onSelectFinding?: (findingId: string) => void;
  onOpenSource?: (target: SourceLocationTarget) => void;
}

/** Render lifecycle bucket tabs and the matching regression finding items list. */
export function ComparisonFindingsSection({
  summary,
  activeBucket,
  onBucketChange,
  activeItems,
  onSelectFinding,
  onOpenSource,
}: ComparisonFindingsSectionProps) {
  const { t: translate } = useTranslation();

  const tabs = useMemo(
    () => [
      {
        key: "new" as const,
        label: translate("agent:compareTabNew", { defaultValue: "New" }),
        count: summary.new_count,
        tone: "text-severity-critical",
      },
      {
        key: "fixed" as const,
        label: translate("agent:compareTabFixed", { defaultValue: "Fixed" }),
        count: summary.fixed_count,
        tone: "text-success",
      },
      {
        key: "persisted" as const,
        label: translate("agent:compareTabPersisted", { defaultValue: "Persisted" }),
        count: summary.persisted_count,
        tone: "text-warning",
      },
      {
        key: "reopened" as const,
        label: translate("agent:compareTabReopened", { defaultValue: "Reopened" }),
        count: summary.reopened_count,
        tone: "text-severity-high",
      },
    ],
    [summary, translate],
  );

  return (
    <>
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
              onClick={() => onBucketChange(item.key)}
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
                    {item.status && <span>{statusLabels[item.status] ?? item.status}</span>}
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
    </>
  );
}
