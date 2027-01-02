import { useTranslation } from "react-i18next";
import { Check, Copy } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/shared/utils/utils";
import type { FuzzPreviewProof } from "./proofExtractors";

export interface FuzzProofPanelProps {
  fuzzProof: FuzzPreviewProof;
  copiedKey: string | null;
  onCopyText: (key: string, value: string, successMessage: string) => void | Promise<void>;
}

export function FuzzProofPanel({ fuzzProof, copiedKey, onCopyText }: FuzzProofPanelProps) {
  const { t: translate } = useTranslation();
  const crashInputPreview = fuzzProof.crashInputPreview;

  return (
    <section
      data-testid="replay-fuzz-proof-panel"
      aria-label={translate("agent:replayTabFuzzProof", {
        defaultValue: "libFuzzer / ASan",
      })}
      className="space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          {fuzzProof.triggered !== null && (
            <span
              className={cn(
                "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium",
                fuzzProof.triggered
                  ? "border-rose-500/45 bg-rose-500/10 text-rose-700 dark:text-rose-300"
                  : "border-border bg-muted/60 text-muted-foreground",
              )}
            >
              {fuzzProof.triggered
                ? translate("agent:replayProofVerified", { defaultValue: "Verified" })
                : translate("agent:replayProofNotVerified", {
                    defaultValue: "Not verified",
                  })}
            </span>
          )}
          {(fuzzProof.sanitizer || fuzzProof.engine) && (
            <span className="rounded border border-rose-500/40 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase text-rose-700 dark:text-rose-300">
              {fuzzProof.sanitizer ?? fuzzProof.engine}
            </span>
          )}
          {fuzzProof.errorType && (
            <span className="break-all font-mono text-[11px] text-foreground">
              {fuzzProof.errorType}
            </span>
          )}
        </div>
        {fuzzProof.elapsedMs !== null && (
          <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
            {translate("agent:replayElapsedMs", {
              ms: fuzzProof.elapsedMs,
              defaultValue: `耗时 ${fuzzProof.elapsedMs} ms`,
            })}
          </span>
        )}
      </div>

      <dl className="grid grid-cols-2 gap-x-4 gap-y-2 border-y border-border/60 py-2.5 font-mono text-xs sm:grid-cols-3">
        <div>
          <dt className="font-sans text-[11px] text-muted-foreground">
            {translate("agent:replayFuzzMinimizedLen", {
              defaultValue: "Minimized length",
            })}
          </dt>
          <dd className="tabular-nums text-foreground">
            {fuzzProof.minimizedLen !== null ? `${fuzzProof.minimizedLen} B` : "—"}
          </dd>
        </div>
        <div>
          <dt className="font-sans text-[11px] text-muted-foreground">
            {translate("agent:replayFuzzExecutions", { defaultValue: "Executions" })}
          </dt>
          <dd className="tabular-nums text-foreground">
            {fuzzProof.executions !== null ? fuzzProof.executions : "—"}
          </dd>
        </div>
        <div>
          <dt className="font-sans text-[11px] text-muted-foreground">
            {translate("agent:replayFuzzCoverageEdges", { defaultValue: "Coverage edges" })}
          </dt>
          <dd className="tabular-nums text-foreground">
            {fuzzProof.coverageEdges !== null ? fuzzProof.coverageEdges : "—"}
          </dd>
        </div>
      </dl>

      {fuzzProof.error && (
        <p
          role="alert"
          className="border-l-2 border-destructive bg-destructive/5 px-3 py-2 text-xs text-destructive"
        >
          {fuzzProof.error}
        </p>
      )}

      {crashInputPreview && (
        <div className="space-y-1">
          <div className="flex items-center justify-between gap-2">
            <h4 className="font-mono text-[11px] font-medium text-muted-foreground">
              {translate("agent:replayFuzzCrashInputPreview", {
                defaultValue: "Crash input preview",
              })}
            </h4>
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-6 gap-1 border-border/70 bg-transparent px-2 text-[11px]"
              onClick={() =>
                void onCopyText(
                  "fuzz-input-preview",
                  crashInputPreview,
                  translate("agent:copied", { defaultValue: "Copied" }),
                )
              }
            >
              {copiedKey === "fuzz-input-preview" ? (
                <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="size-3" />
              )}
              {translate("agent:replayFuzzCopyInput", { defaultValue: "Copy crash input" })}
            </Button>
          </div>
          <pre className="custom-scrollbar max-h-36 overflow-auto whitespace-pre-wrap break-all border border-border/70 bg-surface-sunken p-3 font-mono text-xs text-foreground">
            {crashInputPreview}
          </pre>
        </div>
      )}

      {fuzzProof.crashInputHex && (
        <div className="space-y-1">
          <h4 className="font-mono text-[11px] font-medium text-muted-foreground">
            {translate("agent:replayFuzzCrashInputHex", {
              defaultValue: "Crash input (hex)",
            })}
          </h4>
          <pre className="custom-scrollbar max-h-32 overflow-auto whitespace-pre-wrap break-all border border-border/70 bg-surface-sunken p-3 font-mono text-[11px] text-foreground">
            {fuzzProof.crashInputHex}
          </pre>
        </div>
      )}

      {fuzzProof.frames.length > 0 && (
        <div className="space-y-1">
          <h4 className="font-mono text-[11px] font-medium text-muted-foreground">
            {translate("agent:replayFuzzCrashFrames", { defaultValue: "Crash frames" })}
          </h4>
          <ol className="custom-scrollbar max-h-44 space-y-0.5 overflow-auto border border-border/70 bg-surface-sunken px-3 py-2 font-mono text-[11px] text-foreground">
            {fuzzProof.frames.map((frame, idx) => (
              <li key={`${frame}-${idx}`} className="break-all">
                <span className="mr-2 select-none text-muted-foreground">#{idx}</span>
                {frame}
              </li>
            ))}
          </ol>
        </div>
      )}

      {!crashInputPreview &&
        !fuzzProof.crashInputHex &&
        fuzzProof.frames.length === 0 &&
        !fuzzProof.error && (
          <p className="border border-dashed border-border/60 px-3 py-3 text-center text-xs text-muted-foreground">
            {translate("agent:replayFuzzNoDetails", {
              defaultValue: "No crash input or stack frames recorded.",
            })}
          </p>
        )}
    </section>
  );
}
