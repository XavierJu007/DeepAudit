import { useTranslation } from "react-i18next";
import { cn } from "@/shared/utils/utils";
import type { PatchSummaryBreakdown } from "../helpers";

export interface PatchSummarySectionProps {
  patchSummary: PatchSummaryBreakdown;
}

interface PatchMetricCell {
  metric: string;
  label: string;
  value: number;
  cellClass: string;
  valueClass: string;
}

/** Displays patch auto-verification metrics, distribution bar, and failure details. */
export function PatchSummarySection({
  patchSummary,
}: PatchSummarySectionProps) {
  const { t: translate } = useTranslation();

  const metrics: PatchMetricCell[] = [
    {
      metric: "attempted",
      label: translate("agent:v15PatchAttempted"),
      value: patchSummary.attempted,
      cellClass: "py-1 sm:py-0 sm:pr-4",
      valueClass: "text-foreground",
    },
    {
      metric: "patch_verified",
      label: translate("agent:v15PatchVerified"),
      value: patchSummary.verified,
      cellClass: "py-1 sm:px-4 sm:py-0",
      valueClass: "text-success",
    },
    {
      metric: "failed",
      label: translate("agent:v15PatchFailed"),
      value: patchSummary.failed,
      cellClass: "py-1 sm:px-4 sm:py-0",
      valueClass:
        patchSummary.failed > 0
          ? "text-severity-critical"
          : "text-muted-foreground",
    },
    {
      metric: "skipped",
      label: translate("agent:v15PatchSkipped"),
      value: patchSummary.skipped,
      cellClass: "py-1 sm:py-0 sm:pl-4",
      valueClass: "text-muted-foreground",
    },
  ];

  const barSegments = [
    { key: "verified", count: patchSummary.verified, barClass: "bg-success" },
    {
      key: "failed",
      count: patchSummary.failed,
      barClass: "bg-severity-critical",
    },
    {
      key: "skipped",
      count: patchSummary.skipped,
      barClass: "bg-muted-foreground/45",
    },
  ];

  const attemptedDenominator = Math.max(1, patchSummary.attempted);

  const failureDetails = [
    patchSummary.stillVulnerable > 0 &&
      `${translate("agent:patchStatusStillVulnerable")} ${patchSummary.stillVulnerable}`,
    patchSummary.applyError > 0 &&
      `${translate("agent:patchStatusApplyError")} ${patchSummary.applyError}`,
    patchSummary.testsFailed > 0 &&
      `${translate("agent:patchStatusTestsFailed")} ${patchSummary.testsFailed}`,
    patchSummary.patchFailed > 0 &&
      `${translate("agent:patchStatusFailed")} ${patchSummary.patchFailed}`,
  ]
    .filter(Boolean)
    .join(" · ");

  return (
    <section
      data-patch-verify-summary=""
      aria-label={translate("agent:v15PatchSummaryTitle")}
      className="space-y-3 border-b border-border/60 pb-5"
    >
      <h3 className="text-sm font-semibold text-foreground">
        {translate("agent:v15PatchSummaryTitle")}
      </h3>
      <dl className="grid grid-cols-2 border-y border-border/60 py-3 sm:grid-cols-4 sm:divide-x sm:divide-border/50">
        {metrics.map((item) => (
          <div
            key={item.metric}
            data-patch-metric={item.metric}
            className={item.cellClass}
          >
            <dt className="text-[11px] text-muted-foreground">{item.label}</dt>
            <dd
              className={cn(
                "mt-1 font-mono text-lg font-semibold tabular-nums",
                item.valueClass,
              )}
            >
              {item.value}
            </dd>
          </div>
        ))}
      </dl>

      <div
        aria-hidden="true"
        className="flex h-1 w-full overflow-hidden bg-border/40"
      >
        {barSegments.map(
          (segment) =>
            segment.count > 0 && (
              <div
                key={segment.key}
                className={segment.barClass}
                style={{
                  width: `${(segment.count / attemptedDenominator) * 100}%`,
                }}
              />
            ),
        )}
      </div>

      {patchSummary.failed > 0 && (
        <p className="font-mono text-[11px] tabular-nums text-muted-foreground">
          {failureDetails}
        </p>
      )}
    </section>
  );
}
