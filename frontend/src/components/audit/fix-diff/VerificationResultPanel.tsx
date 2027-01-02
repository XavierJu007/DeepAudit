import { ArrowRight, ChevronDown, ChevronRight } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { PatchVerificationRun } from "@/shared/api/researchWorkbench";
import { cn } from "@/shared/utils/utils";
import {
  buildDualProofSteps,
  formatRunDuration,
  hasVerificationLogs,
  OUTCOME_STYLE,
} from "./verificationMeta";

export interface VerificationResultPanelProps {
  verificationRun: PatchVerificationRun;
  logsOpen: boolean;
  onToggleLogs: () => void;
}

export function VerificationResultPanel({
  verificationRun,
  logsOpen,
  onToggleLogs,
}: VerificationResultPanelProps) {
  const { t } = useTranslation();
  const outcomeStyle = OUTCOME_STYLE[verificationRun.outcome];
  const runDuration = formatRunDuration(verificationRun.duration_ms);
  const isDualProofRun = verificationRun.verification_mode === "dual_proof";
  const dualProofSteps = isDualProofRun ? buildDualProofSteps(verificationRun) : [];
  const hasLogs = hasVerificationLogs(verificationRun);

  return (
    <div className="border-b border-border/60 py-2 text-xs">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className={cn("inline-flex items-center gap-1.5 font-medium", outcomeStyle.text)}>
          <span aria-hidden="true" className={cn("h-1.5 w-1.5 rounded-full", outcomeStyle.dot)} />
          {t(outcomeStyle.labelKey, { defaultValue: outcomeStyle.fallback })}
        </span>
        {runDuration && (
          <span className="font-mono text-[11px] text-muted-foreground tabular-nums">{runDuration}</span>
        )}
        {verificationRun.exit_code != null && (
          <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
            {t("audit:patchExitCode", { code: verificationRun.exit_code, defaultValue: `Exit ${verificationRun.exit_code}` })}
          </span>
        )}
        {verificationRun.patch_sha256 && (
          <code title={verificationRun.patch_sha256} className="font-mono text-[11px] text-muted-foreground">
            {verificationRun.patch_sha256.slice(0, 8)}
          </code>
        )}
        {verificationRun.profile_name && (
          <span className="font-mono text-[11px] text-muted-foreground">{verificationRun.profile_name}</span>
        )}
        {hasLogs && (
          <button
            type="button"
            aria-expanded={logsOpen}
            onClick={onToggleLogs}
            className="ml-auto inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
          >
            {logsOpen ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />}
            {logsOpen
              ? t("audit:patchHideLogs", { defaultValue: "Hide logs" })
              : t("audit:patchShowLogs", { defaultValue: "Show logs" })}
          </button>
        )}
      </div>
      {isDualProofRun && dualProofSteps.length > 0 && (
        <ol className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1.5 border-t border-border/50 pt-2 text-[11px]">
          {dualProofSteps.map((step, index) => (
            <li key={step.labelKey} className="inline-flex items-center gap-1.5">
              {index > 0 && <ArrowRight aria-hidden="true" className="size-3 text-muted-foreground/70" />}
              <span className="inline-flex items-center gap-1.5 border border-border/60 px-2 py-0.5">
                <span className="text-muted-foreground">
                  {t(step.labelKey, { defaultValue: step.labelFallback })}
                </span>
                <span aria-hidden="true" className={cn("h-1.5 w-1.5 rounded-full", step.dot)} />
                <span className={cn("font-medium", step.text)}>
                  {t(step.statusKey, { defaultValue: step.statusFallback })}
                </span>
              </span>
            </li>
          ))}
        </ol>
      )}
      {verificationRun.summary && (
        <p className="mt-1 break-words text-foreground/90">{verificationRun.summary}</p>
      )}
      {logsOpen && (
        <div className="mt-2 space-y-2 border-t border-border/50 pt-2">
          {verificationRun.poc_before_excerpt && (
            <div>
              <p className="mb-1 font-mono text-[11px] text-muted-foreground">
                {t("audit:dualProofBeforeExcerpt", { defaultValue: "Before PoC excerpt" })}
              </p>
              <pre className="custom-scrollbar max-h-48 overflow-auto whitespace-pre-wrap break-all border-l-2 border-rose-500/50 pl-3 font-mono text-[11px] text-foreground/90">
                {verificationRun.poc_before_excerpt}
              </pre>
            </div>
          )}
          {verificationRun.poc_after_excerpt && (
            <div>
              <p className="mb-1 font-mono text-[11px] text-muted-foreground">
                {t("audit:dualProofAfterExcerpt", { defaultValue: "After PoC excerpt" })}
              </p>
              <pre className="custom-scrollbar max-h-48 overflow-auto whitespace-pre-wrap break-all border-l-2 border-emerald-500/50 pl-3 font-mono text-[11px] text-foreground/90">
                {verificationRun.poc_after_excerpt}
              </pre>
            </div>
          )}
          {verificationRun.stdout_excerpt && (
            <div>
              <p className="mb-1 font-mono text-[11px] text-muted-foreground">
                {t("audit:patchStdout", { defaultValue: "Stdout" })}
              </p>
              <pre className="custom-scrollbar max-h-48 overflow-auto whitespace-pre-wrap break-all border-l-2 border-border pl-3 font-mono text-[11px] text-foreground/90">
                {verificationRun.stdout_excerpt}
              </pre>
            </div>
          )}
          {verificationRun.stderr_excerpt && (
            <div>
              <p className="mb-1 font-mono text-[11px] text-muted-foreground">
                {t("audit:patchStderr", { defaultValue: "Stderr" })}
              </p>
              <pre className="custom-scrollbar max-h-48 overflow-auto whitespace-pre-wrap break-all border-l-2 border-rose-500/50 pl-3 font-mono text-[11px] text-rose-700 dark:text-rose-300">
                {verificationRun.stderr_excerpt}
              </pre>
            </div>
          )}
          {!hasLogs && (
            <p className="text-muted-foreground">{t("audit:patchNoLogOutput", { defaultValue: "No output captured." })}</p>
          )}
        </div>
      )}
    </div>
  );
}
