import { useTranslation } from "react-i18next";
import type { TaskComparisonResponse } from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";

export interface ComparisonKpiStripProps {
  summary: TaskComparisonResponse["summary"];
}

interface ComparisonKpiEntry {
  key: string;
  label: string;
  value: number;
  valueClass: string;
  caption?: string;
}

/** Render the 6-KPI summary strip for a task regression comparison. */
export function ComparisonKpiStrip({ summary }: ComparisonKpiStripProps) {
  const { t: translate } = useTranslation();

  const kpis: ComparisonKpiEntry[] = [
    {
      key: "new",
      label: translate("agent:compareKpiNew", { defaultValue: "New" }),
      value: summary.new_count,
      valueClass: summary.new_count > 0 ? "text-severity-critical" : "text-foreground",
    },
    {
      key: "fixed",
      label: translate("agent:compareKpiFixed", { defaultValue: "Fixed" }),
      value: summary.fixed_count,
      valueClass: summary.fixed_count > 0 ? "text-success" : "text-foreground",
    },
    {
      key: "persisted",
      label: translate("agent:compareKpiPersisted", { defaultValue: "Persisted" }),
      value: summary.persisted_count,
      valueClass: summary.persisted_count > 0 ? "text-warning" : "text-foreground",
    },
    {
      key: "reopened",
      label: translate("agent:compareKpiReopened", { defaultValue: "Reopened" }),
      value: summary.reopened_count,
      valueClass: summary.reopened_count > 0 ? "text-severity-high" : "text-foreground",
    },
    {
      key: "verified_patches",
      label: translate("agent:compareKpiVerifiedPatches", {
        defaultValue: "Verified Patches",
      }),
      value: summary.verified_patch_count,
      valueClass: summary.verified_patch_count > 0 ? "text-success" : "text-foreground",
    },
    {
      key: "reused_slices",
      label: translate("agent:compareKpiReusedSlices", { defaultValue: "Reused Slices" }),
      value: summary.reused_slices,
      caption:
        summary.impacted_slices > 0
          ? translate("agent:compareImpactedSlicesCaption", {
              count: summary.impacted_slices,
              defaultValue: "{{count}} impacted",
            })
          : undefined,
      valueClass: summary.reused_slices > 0 ? "text-primary" : "text-foreground",
    },
  ];

  return (
    <dl
      data-regression-kpis=""
      className="grid grid-cols-2 divide-y divide-border/50 border-y border-border/60 sm:grid-cols-3 lg:grid-cols-6 sm:divide-x sm:divide-y-0"
    >
      {kpis.map((kpi) => (
        <div
          key={kpi.key}
          data-regression-kpi={kpi.key}
          className="px-3 py-2.5 first:pl-1 last:pr-1"
        >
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
  );
}
