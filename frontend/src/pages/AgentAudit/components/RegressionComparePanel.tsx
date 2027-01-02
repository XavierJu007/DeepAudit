import { AlertCircle, Loader2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { BaselineSelectorToolbar } from "./regression-compare/BaselineSelectorToolbar";
import { ComparisonFindingsSection } from "./regression-compare/ComparisonFindingsSection";
import { ComparisonKpiStrip } from "./regression-compare/ComparisonKpiStrip";
import { shortTaskId } from "./regression-compare/helpers";
import { SnapshotHistoryPills } from "./regression-compare/SnapshotHistoryPills";
import type { RegressionComparePanelProps } from "./regression-compare/types";
import { useRegressionCompare } from "./regression-compare/useRegressionCompare";

export type {
  RegressionComparePanelProps,
  RegressionLifecycleBucket,
} from "./regression-compare/types";

export function RegressionComparePanel({
  taskId,
  projectId,
  onSelectFinding,
  onOpenSource,
}: RegressionComparePanelProps) {
  const { t: translate } = useTranslation();
  const {
    snapshots,
    loadingMeta,
    baselineOptions,
    selectedBaselineId,
    setSelectedBaselineId,
    manualBaselineId,
    setManualBaselineId,
    comparison,
    loadingCompare,
    compareError,
    activeBucket,
    setActiveBucket,
    activeItems,
    handleManualSubmit,
    handleRefresh,
  } = useRegressionCompare(taskId, projectId);

  return (
    <section
      data-regression-compare-panel=""
      aria-label={translate("agent:compareDrawerTitle", {
        defaultValue: "Regression Compare Workbench",
      })}
      className="space-y-4 text-xs"
    >
      <BaselineSelectorToolbar
        taskId={taskId}
        baselineOptions={baselineOptions}
        selectedBaselineId={selectedBaselineId}
        onSelectBaseline={setSelectedBaselineId}
        manualBaselineId={manualBaselineId}
        onManualBaselineChange={setManualBaselineId}
        onManualSubmit={handleManualSubmit}
        onRefresh={handleRefresh}
        loadingMeta={loadingMeta}
        loadingCompare={loadingCompare}
      />

      <SnapshotHistoryPills
        snapshots={snapshots}
        selectedBaselineId={selectedBaselineId}
        onSelectBaseline={setSelectedBaselineId}
      />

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

          <ComparisonKpiStrip summary={comparison.summary} />

          <ComparisonFindingsSection
            summary={comparison.summary}
            activeBucket={activeBucket}
            onBucketChange={setActiveBucket}
            activeItems={activeItems}
            onSelectFinding={onSelectFinding}
            onOpenSource={onOpenSource}
          />
        </div>
      )}
    </section>
  );
}

export default RegressionComparePanel;
