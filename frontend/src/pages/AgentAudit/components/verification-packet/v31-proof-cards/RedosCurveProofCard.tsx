import { Timer } from "lucide-react";
import { useTranslation } from "react-i18next";
import { cn } from "@/shared/utils/utils";
import type { ResolvedRedosProof } from "../proofExtractors";

export function RedosCurveProofCard({ proof }: { proof: ResolvedRedosProof }) {
  const { t } = useTranslation();
  const numericTimings = proof.timingsMs.filter(
    (v): v is number => typeof v === "number" && Number.isFinite(v) && v >= 0,
  );
  const maxTiming = numericTimings.length > 0 ? Math.max(...numericTimings, 1) : 1;
  const barCount = Math.max(proof.lengths.length, proof.timingsMs.length);

  return (
    <section
      data-v31-redos-proof={proof.catastrophic ? "catastrophic" : "bounded"}
      aria-label={t("agent:v31RedosTitle", "ReDoS Backtracking Curve")}
      className="space-y-2 rounded-md border border-border bg-card/60 p-3 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Timer aria-hidden="true" className="size-3.5 text-amber-600 dark:text-amber-400" />
          <h4 className="font-semibold text-foreground">
            {t("agent:v31RedosTitle", "ReDoS Backtracking Curve")}
          </h4>
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
          {proof.growthRatio !== null && (
            <span>
              {t("agent:v31RedosGrowthLabel", "Growth Ratio")}:{" "}
              <span
                className={cn(
                  "font-semibold",
                  proof.growthRatio >= 4 ? "text-rose-600 dark:text-rose-400" : "text-foreground",
                )}
              >
                {proof.growthRatio.toFixed(2)}×
              </span>
            </span>
          )}
          {proof.timedOutAt !== null && (
            <span className="text-rose-600 dark:text-rose-400">
              {t("agent:v31RedosTimedOutLabel", "Timed Out At")}:{" "}
              <span className="font-semibold">{proof.timedOutAt}</span>
            </span>
          )}
        </div>
      </div>

      {barCount > 0 && (
        <div
          role="img"
          aria-label={t("agent:v31RedosTitle", "ReDoS Backtracking Curve")}
          className="flex h-16 items-end gap-2 rounded border border-border/70 bg-surface-sunken px-3 pb-1.5 pt-2"
        >
          {Array.from({ length: barCount }, (_, idx) => {
            const len = proof.lengths[idx];
            const ms = proof.timingsMs[idx];
            const timedOut = ms === null || ms === undefined;
            const heightPct = timedOut
              ? 100
              : Math.max(8, Math.round((ms / maxTiming) * 100));
            return (
              <div key={`${len ?? idx}-${idx}`} className="flex min-w-0 flex-1 flex-col items-center gap-1 h-full justify-end">
                <span className="truncate font-mono text-[9px] tabular-nums text-muted-foreground">
                  {timedOut ? t("agent:v31RedosTimeoutShort", "timeout") : `${ms.toFixed(ms < 1 ? 2 : 1)}ms`}
                </span>
                <div
                  className={cn(
                    "w-full max-w-[2.5rem] rounded-t-sm",
                    timedOut
                      ? "bg-rose-500/80"
                      : heightPct >= 65
                        ? "bg-amber-500/80"
                        : "bg-primary/65",
                  )}
                  style={{ height: `${heightPct}%` }}
                />
                <span className="font-mono text-[9px] tabular-nums text-muted-foreground">
                  {len !== undefined ? `${t("agent:v31RedosLenPrefix", "len=")}${len}` : idx + 1}
                </span>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
