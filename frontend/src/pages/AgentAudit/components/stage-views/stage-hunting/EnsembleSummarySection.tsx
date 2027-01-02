import { useTranslation } from "react-i18next";
import type { EnsembleSummary } from "@/shared/api/agentTasks";

export interface EnsembleSummarySectionProps {
  summary: EnsembleSummary;
}

/** Displays multi-pass ensemble execution counts and per-pass telemetry. */
export function EnsembleSummarySection({ summary }: EnsembleSummarySectionProps) {
  const { t: translate } = useTranslation();

  return (
    <section className="space-y-2 border-b border-border/50 pb-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-sm font-semibold text-foreground">
          {translate("agent:ensembleSummaryTitle")}
        </h3>
        <span className="font-mono text-xs text-muted-foreground">
          {translate("agent:ensembleSummaryStats", {
            completed: summary.completed_passes ?? 0,
            total: summary.pass_count ?? 0,
            raw: summary.raw_candidates_total ?? 0,
            merged: summary.merged_candidates_total ?? 0,
            unanimous: summary.unanimous_count ?? 0,
            majority: summary.majority_count ?? 0,
            single: summary.single_pass_count ?? 0,
          })}
        </span>
      </div>
      {Array.isArray(summary.passes) && summary.passes.length > 0 && (
        <div className="divide-y divide-border/40 text-xs">
          {summary.passes.map((p) => (
            <div
              key={p.pass_index}
              className="flex flex-wrap items-center justify-between gap-2 py-1.5 font-mono"
            >
              <span className="text-foreground">
                P{p.pass_index}/{summary.pass_count ?? "?"} · {p.label}
              </span>
              <span className="text-muted-foreground">
                temp={p.temperature} · {p.slices_completed} slices · {p.raw_findings} raw ·{" "}
                {p.status}
              </span>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
