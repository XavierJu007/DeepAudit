import { Bug } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { ResolvedNativeCrashProof } from "../proofExtractors";

export function NativeCrashProofCard({ proof }: { proof: ResolvedNativeCrashProof }) {
  const { t } = useTranslation();

  return (
    <section
      data-v31-native-crash-proof={proof.sanitizer ?? "native"}
      aria-label={t("agent:v31NativeCrashTitle", "Native Sanitizer Crash Proof")}
      className="space-y-2 rounded-md border border-border bg-card/60 p-3 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Bug aria-hidden="true" className="size-3.5 text-rose-600 dark:text-rose-400" />
          <h4 className="font-semibold text-foreground">
            {t("agent:v31NativeCrashTitle", "Native Sanitizer Crash Proof")}
          </h4>
          {proof.sanitizer && (
            <span className="rounded border border-rose-500/40 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase text-rose-700 dark:text-rose-300">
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

      {proof.frames.length > 0 && (
        <div className="space-y-1">
          <p className="text-[11px] text-muted-foreground">
            {t("agent:v31NativeFramesLabel", "Crash Frames")}
          </p>
          <ol className="max-h-36 space-y-0.5 overflow-auto rounded border border-border/70 bg-surface-sunken px-2.5 py-1.5 font-mono text-[11px] text-foreground">
            {proof.frames.slice(0, 12).map((frame, idx) => (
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
