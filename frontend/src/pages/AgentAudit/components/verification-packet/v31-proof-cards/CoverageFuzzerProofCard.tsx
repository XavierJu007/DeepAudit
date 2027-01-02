import { Bug, ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";
import { cn } from "@/shared/utils/utils";
import type { ResolvedCoverageFuzzerProof } from "./v32ProofExtractors";

export function CoverageFuzzerProofCard({ proof }: { proof: ResolvedCoverageFuzzerProof }) {
  const { t } = useTranslation();
  const isLiveTier = proof.tier === "tier_a_live_verified";
  const isVerified = proof.verified === true || (proof.verified !== false && isLiveTier);
  const hasMetrics =
    proof.minimizedLen !== null || proof.executions !== null || proof.coverageEdges !== null;

  return (
    <section
      data-v32-fuzz-proof={proof.sanitizer ?? proof.engine ?? "fuzz"}
      aria-label={t("agent:v32FuzzProofTitle", "Coverage-Guided Fuzzing Proof")}
      className="space-y-2 rounded-md border border-border bg-card/60 p-3 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Bug
            aria-hidden="true"
            className={cn(
              "size-3.5",
              isVerified ? "text-rose-600 dark:text-rose-400" : "text-primary",
            )}
          />
          <h4 className="font-semibold text-foreground">
            {t("agent:v32FuzzProofTitle", "Coverage-Guided Fuzzing Proof")}
          </h4>
          {(isVerified || proof.verified === false) && (
            <span
              data-v32-fuzz-verified={isVerified ? "true" : "false"}
              className={cn(
                "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium",
                isVerified
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                  : "border-border bg-muted/60 text-muted-foreground",
              )}
            >
              {isVerified && <ShieldCheck aria-hidden="true" className="size-3" />}
              {isVerified && isLiveTier
                ? t("agent:v31OastTierVerified", "tier_a_live_verified")
                : isVerified
                  ? t("agent:replayProofVerified", "Verified")
                  : t("agent:replayProofNotVerified", "Not verified")}
            </span>
          )}
          {proof.engine && (
            <span
              data-v32-fuzz-engine={proof.engine}
              className="rounded border border-primary/35 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-primary"
            >
              {proof.engine}
            </span>
          )}
          {proof.sanitizer && (
            <span
              data-v32-fuzz-sanitizer={proof.sanitizer}
              className="rounded border border-rose-500/40 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase text-rose-700 dark:text-rose-300"
            >
              {proof.sanitizer}
            </span>
          )}
        </div>
        {proof.errorType && (
          <span className="break-all font-mono text-[11px] text-muted-foreground">
            {t("agent:v31NativeErrorTypeLabel", "Error Type")}:{" "}
            <span className="text-foreground">{proof.errorType}</span>
          </span>
        )}
      </div>

      {hasMetrics && (
        <dl className="grid grid-cols-1 gap-x-4 gap-y-1 font-mono text-[11px] tabular-nums sm:grid-cols-3">
          {proof.minimizedLen !== null && (
            <div className="flex min-w-0 items-baseline gap-1.5">
              <dt className="shrink-0 font-sans text-muted-foreground">
                {t("agent:replayFuzzMinimizedLen", "Minimized length")}:
              </dt>
              <dd className="text-foreground">{proof.minimizedLen} B</dd>
            </div>
          )}
          {proof.executions !== null && (
            <div className="flex min-w-0 items-baseline gap-1.5">
              <dt className="shrink-0 font-sans text-muted-foreground">
                {t("agent:replayFuzzExecutions", "Executions")}:
              </dt>
              <dd className="text-foreground">{proof.executions.toLocaleString()}</dd>
            </div>
          )}
          {proof.coverageEdges !== null && (
            <div className="flex min-w-0 items-baseline gap-1.5">
              <dt className="shrink-0 font-sans text-muted-foreground">
                {t("agent:replayFuzzCoverageEdges", "Coverage edges")}:
              </dt>
              <dd className="text-foreground">{proof.coverageEdges.toLocaleString()}</dd>
            </div>
          )}
        </dl>
      )}

      {proof.crashInputPreview && (
        <div className="space-y-1">
          <p className="text-[11px] text-muted-foreground">
            {t("agent:replayFuzzCrashInputPreview", "Crash input preview")}
          </p>
          <pre className="max-h-28 overflow-auto whitespace-pre-wrap break-all rounded border border-border/70 bg-surface-sunken px-2.5 py-1.5 font-mono text-[11px] text-foreground">
            {proof.crashInputPreview}
          </pre>
        </div>
      )}

      {proof.crashInputHex && (
        <div className="space-y-1">
          <p className="text-[11px] text-muted-foreground">
            {t("agent:replayFuzzCrashInputHex", "Crash input (hex)")}
          </p>
          <pre className="max-h-24 overflow-auto whitespace-pre-wrap break-all rounded border border-border/70 bg-surface-sunken px-2.5 py-1.5 font-mono text-[11px] text-muted-foreground">
            {proof.crashInputHex}
          </pre>
        </div>
      )}

      {proof.crashFrames.length > 0 && (
        <div className="space-y-1">
          <p className="text-[11px] text-muted-foreground">
            {t("agent:replayFuzzCrashFrames", "Crash frames")}
          </p>
          <ol className="max-h-36 space-y-0.5 overflow-auto rounded border border-border/70 bg-surface-sunken px-2.5 py-1.5 font-mono text-[11px] text-foreground">
            {proof.crashFrames.slice(0, 12).map((frame, idx) => (
              <li key={`${frame}-${idx}`} className="break-all">
                <span className="mr-2 select-none text-muted-foreground">#{idx}</span>
                {frame}
              </li>
            ))}
          </ol>
        </div>
      )}
    </section>
  );
}
