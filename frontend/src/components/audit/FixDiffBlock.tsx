import { useState } from "react";
import { useTranslation } from "react-i18next";
import {
  ArrowRight,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  FlaskConical,
  Loader2,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  verifyDualProof,
  verifyProjectPatch,
  type PatchVerificationOutcome,
  type PatchVerificationRun,
} from "@/shared/api/researchWorkbench";
import { cn, downloadBlob } from "@/shared/utils/utils";

export interface FixDiffBlockProps {
  remediation?: string | null;
  fixDiff?: string | null;
  filePath?: string | null;
  defaultExpanded?: boolean;
  projectId?: string;
  findingKind?: string;
  findingId?: string;
  taskId?: string | null;
  canVerify?: boolean;
  pocScript?: string | null;
  pocLanguage?: string | null;
  onDownloadPatch?: () => void;
}

const OUTCOME_STYLE: Record<PatchVerificationOutcome, { dot: string; text: string; labelKey: string; fallback: string }> = {
  VERIFIED_FIX: {
    dot: "bg-emerald-500",
    text: "text-emerald-700 dark:text-emerald-300",
    labelKey: "audit:patchOutcomeVerifiedFix",
    fallback: "Verified fix",
  },
  FIX_INCOMPLETE: {
    dot: "bg-rose-500",
    text: "text-rose-700 dark:text-rose-300",
    labelKey: "audit:patchOutcomeFixIncomplete",
    fallback: "Fix incomplete",
  },
  POC_NOT_REPRODUCED: {
    dot: "bg-amber-500",
    text: "text-amber-700 dark:text-amber-300",
    labelKey: "audit:patchOutcomePocNotReproduced",
    fallback: "PoC not reproduced",
  },
  TESTS_PASSED: {
    dot: "bg-emerald-500",
    text: "text-emerald-700 dark:text-emerald-300",
    labelKey: "audit:patchOutcomeTestsPassed",
    fallback: "Tests passed",
  },
  PATCH_APPLIED_NO_TESTS: {
    dot: "bg-sky-500",
    text: "text-sky-700 dark:text-sky-300",
    labelKey: "audit:patchOutcomeAppliedNoTests",
    fallback: "Patch applied (no tests)",
  },
  REGRESSION_DETECTED: {
    dot: "bg-rose-500",
    text: "text-rose-700 dark:text-rose-300",
    labelKey: "audit:patchOutcomeRegressionDetected",
    fallback: "Regression detected",
  },
  PATCH_NOT_APPLICABLE: {
    dot: "bg-rose-500",
    text: "text-rose-700 dark:text-rose-300",
    labelKey: "audit:patchOutcomeNotApplicable",
    fallback: "Patch not applicable",
  },
  NO_TEST_PROFILE: {
    dot: "bg-amber-500",
    text: "text-amber-700 dark:text-amber-300",
    labelKey: "audit:patchOutcomeNoTestProfile",
    fallback: "No test profile",
  },
  SANDBOX_UNAVAILABLE: {
    dot: "bg-amber-500",
    text: "text-amber-700 dark:text-amber-300",
    labelKey: "audit:patchOutcomeSandboxUnavailable",
    fallback: "Sandbox unavailable",
  },
  TIMED_OUT: {
    dot: "bg-amber-500",
    text: "text-amber-700 dark:text-amber-300",
    labelKey: "audit:patchOutcomeTimedOut",
    fallback: "Timed out",
  },
};

interface ProofStep {
  labelKey: string;
  labelFallback: string;
  statusKey: string;
  statusFallback: string;
  dot: string;
  text: string;
}

function buildDualProofSteps(run: PatchVerificationRun): ProofStep[] {
  const notReproduced =
    run.outcome === "POC_NOT_REPRODUCED" || run.poc_before_outcome === "POC_NOT_REPRODUCED";
  const patchFailed = run.outcome === "PATCH_NOT_APPLICABLE";

  const beforeStep: ProofStep =
    run.poc_before_outcome === "BEFORE_VULNERABLE"
      ? {
          labelKey: "audit:dualProofStepBefore",
          labelFallback: "Before PoC",
          statusKey: "audit:dualProofStatusVulnerable",
          statusFallback: "Vulnerable",
          dot: "bg-rose-500",
          text: "text-rose-700 dark:text-rose-300",
        }
      : notReproduced
        ? {
            labelKey: "audit:dualProofStepBefore",
            labelFallback: "Before PoC",
            statusKey: "audit:dualProofStatusNotReproduced",
            statusFallback: "Not reproduced",
            dot: "bg-amber-500",
            text: "text-amber-700 dark:text-amber-300",
          }
        : {
            labelKey: "audit:dualProofStepBefore",
            labelFallback: "Before PoC",
            statusKey: "audit:dualProofStatusSkipped",
            statusFallback: "Skipped",
            dot: "bg-slate-400",
            text: "text-muted-foreground",
          };

  const patchStep: ProofStep = patchFailed
    ? {
        labelKey: "audit:dualProofStepPatch",
        labelFallback: "Patch",
        statusKey: "audit:dualProofStatusNotApplicable",
        statusFallback: "Not applicable",
        dot: "bg-rose-500",
        text: "text-rose-700 dark:text-rose-300",
      }
    : notReproduced
      ? {
          labelKey: "audit:dualProofStepPatch",
          labelFallback: "Patch",
          statusKey: "audit:dualProofStatusSkipped",
          statusFallback: "Skipped",
          dot: "bg-slate-400",
          text: "text-muted-foreground",
        }
      : {
          labelKey: "audit:dualProofStepPatch",
          labelFallback: "Patch",
          statusKey: "audit:dualProofStatusApplied",
          statusFallback: "Applied",
          dot: "bg-emerald-500",
          text: "text-emerald-700 dark:text-emerald-300",
        };

  let afterStep: ProofStep;
  if (run.outcome === "VERIFIED_FIX" || (run.poc_after_outcome === "AFTER_BLOCKED" && run.outcome !== "REGRESSION_DETECTED")) {
    afterStep = {
      labelKey: "audit:dualProofStepAfter",
      labelFallback: "After PoC / Tests",
      statusKey: "audit:dualProofStatusBlocked",
      statusFallback: "Blocked",
      dot: "bg-emerald-500",
      text: "text-emerald-700 dark:text-emerald-300",
    };
  } else if (run.outcome === "FIX_INCOMPLETE") {
    afterStep = {
      labelKey: "audit:dualProofStepAfter",
      labelFallback: "After PoC / Tests",
      statusKey: "audit:dualProofStatusStillVulnerable",
      statusFallback: "Still vulnerable",
      dot: "bg-rose-500",
      text: "text-rose-700 dark:text-rose-300",
    };
  } else if (run.outcome === "REGRESSION_DETECTED") {
    afterStep = {
      labelKey: "audit:dualProofStepAfter",
      labelFallback: "After PoC / Tests",
      statusKey: "audit:dualProofStatusRegression",
      statusFallback: "Regression",
      dot: "bg-rose-500",
      text: "text-rose-700 dark:text-rose-300",
    };
  } else if (run.outcome === "TIMED_OUT") {
    afterStep = {
      labelKey: "audit:dualProofStepAfter",
      labelFallback: "After PoC / Tests",
      statusKey: "audit:dualProofStatusTimedOut",
      statusFallback: "Timed out",
      dot: "bg-amber-500",
      text: "text-amber-700 dark:text-amber-300",
    };
  } else if (run.outcome === "SANDBOX_UNAVAILABLE") {
    afterStep = {
      labelKey: "audit:dualProofStepAfter",
      labelFallback: "After PoC / Tests",
      statusKey: "audit:dualProofStatusUnavailable",
      statusFallback: "Unavailable",
      dot: "bg-amber-500",
      text: "text-amber-700 dark:text-amber-300",
    };
  } else {
    afterStep = {
      labelKey: "audit:dualProofStepAfter",
      labelFallback: "After PoC / Tests",
      statusKey: "audit:dualProofStatusSkipped",
      statusFallback: "Skipped",
      dot: "bg-slate-400",
      text: "text-muted-foreground",
    };
  }

  return [beforeStep, patchStep, afterStep];
}

function formatRunDuration(ms: number | null): string | null {
  if (ms == null || !Number.isFinite(ms)) return null;
  if (ms >= 1000) return `${(ms / 1000).toFixed(1)}s`;
  return `${ms}ms`;
}

function diffLineClass(line: string): string {
  if (line.startsWith("---") || line.startsWith("+++")) {
    return "border-l-2 border-transparent bg-muted/40 font-semibold text-muted-foreground";
  }
  if (line.startsWith("@@")) {
    return "border-l-2 border-primary/50 bg-primary/10 font-medium text-primary";
  }
  if (line.startsWith("+")) {
    return "border-l-2 border-[hsl(var(--diff-add))] bg-[hsl(var(--diff-add-bg))] text-emerald-700 dark:text-emerald-300";
  }
  if (line.startsWith("-")) {
    return "border-l-2 border-[hsl(var(--diff-remove))] bg-[hsl(var(--diff-remove-bg))] text-rose-700 dark:text-rose-300";
  }
  return "border-l-2 border-transparent text-foreground/85";
}

export function FixDiffBlock({
  remediation,
  fixDiff,
  filePath,
  defaultExpanded = true,
  projectId,
  findingKind,
  findingId,
  taskId,
  canVerify = false,
  pocScript,
  pocLanguage,
  onDownloadPatch,
}: FixDiffBlockProps) {
  const { t } = useTranslation();
  const [expanded, setExpanded] = useState(defaultExpanded);
  const [copied, setCopied] = useState(false);
  const [verifyingMode, setVerifyingMode] = useState<"tests" | "dual_proof" | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [verificationRun, setVerificationRun] = useState<PatchVerificationRun | null>(null);
  const [logsOpen, setLogsOpen] = useState(false);

  const cleanRemediation = remediation?.trim() || "";
  const cleanDiff = fixDiff?.trim() || "";
  const cleanPoc = pocScript?.trim() || "";
  if (!cleanRemediation && !cleanDiff) return null;

  const verifying = verifyingMode !== null;
  const showVerifyButton = Boolean(projectId && cleanDiff && canVerify);
  const showDualProofButton = Boolean(projectId && cleanDiff && cleanPoc && canVerify);

  async function handleCopyPatch() {
    if (!cleanDiff) return;
    try {
      await navigator.clipboard.writeText(cleanDiff);
      setCopied(true);
      toast.success(t("audit:patchCopied", { defaultValue: "Patch copied" }));
      setTimeout(() => setCopied(false), 1500);
    } catch {
      toast.error(t("common:copyFailed", { defaultValue: "Failed to copy" }));
    }
  }

  function handleDownloadPatch() {
    if (!cleanDiff) return;
    if (onDownloadPatch) {
      onDownloadPatch();
      return;
    }
    const base =
      (findingId || filePath?.split(/[\\/]/).pop() || "fix")
        .replace(/[^a-zA-Z0-9._-]/g, "_")
        .slice(0, 64) || "fix";
    const content = cleanDiff.endsWith("\n") ? cleanDiff : `${cleanDiff}\n`;
    downloadBlob(new Blob([content], { type: "text/x-patch;charset=utf-8" }), `shadowlens-${base}.patch`);
  }

  async function handleVerifyPatch() {
    if (!projectId || !cleanDiff || verifying) return;
    setVerifyingMode("tests");
    setVerifyError(null);
    setLogsOpen(false);
    try {
      const result = await verifyProjectPatch(projectId, {
        patch: cleanDiff,
        ...(findingKind ? { finding_kind: findingKind } : {}),
        ...(findingId ? { finding_id: findingId } : {}),
        ...(taskId ? { task_id: taskId } : {}),
      });
      setVerificationRun(result);
    } catch (error) {
      const message = error instanceof Error ? error.message : t("audit:verifyPatchFailed", { defaultValue: "Could not verify patch" });
      setVerifyError(message);
    } finally {
      setVerifyingMode(null);
    }
  }

  async function handleVerifyDualProof() {
    if (!projectId || !cleanDiff || !cleanPoc || verifying) return;
    setVerifyingMode("dual_proof");
    setVerifyError(null);
    setLogsOpen(false);
    try {
      const result = await verifyDualProof(projectId, {
        patch: cleanDiff,
        poc_script: cleanPoc,
        poc_language: pocLanguage?.trim() || "python",
        ...(findingKind ? { finding_kind: findingKind } : {}),
        ...(findingId ? { finding_id: findingId } : {}),
        ...(taskId ? { task_id: taskId } : {}),
      });
      setVerificationRun(result);
    } catch (error) {
      const message = error instanceof Error ? error.message : t("audit:verifyPatchFailed", { defaultValue: "Could not verify patch" });
      setVerifyError(message);
    } finally {
      setVerifyingMode(null);
    }
  }

  const outcomeStyle = verificationRun ? OUTCOME_STYLE[verificationRun.outcome] : null;
  const runDuration = verificationRun ? formatRunDuration(verificationRun.duration_ms) : null;
  const isDualProofRun = verificationRun?.verification_mode === "dual_proof";
  const dualProofSteps = isDualProofRun && verificationRun ? buildDualProofSteps(verificationRun) : [];
  const hasLogs = Boolean(
    verificationRun?.stdout_excerpt ||
      verificationRun?.stderr_excerpt ||
      verificationRun?.poc_before_excerpt ||
      verificationRun?.poc_after_excerpt,
  );

  return (
    <div className="overflow-hidden border-y border-border/70">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60 py-1.5">
        <button
          type="button"
          aria-expanded={expanded}
          onClick={() => setExpanded(prev => !prev)}
          className="flex min-w-0 items-center gap-1.5 text-left text-xs font-semibold text-foreground hover:text-primary"
        >
          {expanded ? <ChevronDown className="size-3.5 shrink-0" /> : <ChevronRight className="size-3.5 shrink-0" />}
          <Wrench className="size-3.5 shrink-0 text-primary" />
          <span>{t("audit:remediationAndPatch", { defaultValue: "Remediation & Patch" })}</span>
          {filePath && (
            <span className="break-all font-mono text-[11px] font-normal text-muted-foreground">
              {filePath}
            </span>
          )}
        </button>
        {cleanDiff && (
          <div className="flex flex-wrap items-center gap-1.5">
            {showDualProofButton && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={verifying}
                className="h-6 gap-1 px-2 text-xs"
                onClick={() => void handleVerifyDualProof()}
              >
                {verifyingMode === "dual_proof" ? (
                  <Loader2 className="size-3 motion-safe:animate-spin" />
                ) : (
                  <FlaskConical className="size-3" />
                )}
                {verifyingMode === "dual_proof"
                  ? t("audit:verifyingDualProof", { defaultValue: "Running Dual-Proof…" })
                  : t("audit:verifyDualProof", { defaultValue: "Dual-Proof PoC Verify" })}
              </Button>
            )}
            {showVerifyButton && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={verifying}
                className="h-6 gap-1 px-2 text-xs"
                onClick={() => void handleVerifyPatch()}
              >
                {verifyingMode === "tests" ? <Loader2 className="size-3 motion-safe:animate-spin" /> : <ShieldCheck className="size-3" />}
                {verifyingMode === "tests"
                  ? t("audit:verifyingPatch", { defaultValue: "Verifying…" })
                  : t("audit:verifyPatch", { defaultValue: "Verify Patch" })}
              </Button>
            )}
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-6 gap-1 px-2 text-xs"
              onClick={handleDownloadPatch}
            >
              <Download className="size-3" />
              {t("audit:downloadPatch", { defaultValue: "Download .patch" })}
            </Button>
            <Button type="button" size="sm" variant="outline" className="h-6 gap-1 px-2 text-xs" onClick={() => void handleCopyPatch()}>
              {copied ? <Check className="size-3 text-emerald-600 dark:text-emerald-400" /> : <Copy className="size-3" />}
              {copied
                ? t("audit:patchCopied", { defaultValue: "Patch copied" })
                : t("audit:copyPatch", { defaultValue: "Copy Patch" })}
            </Button>
          </div>
        )}
      </div>
      {verifyError && (
        <p role="alert" className="border-b border-destructive/30 px-1 py-2 text-xs text-destructive">
          {verifyError}
        </p>
      )}
      {verificationRun && outcomeStyle && (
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
                onClick={() => setLogsOpen(prev => !prev)}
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
      )}
      {expanded && (
        <div className="space-y-3 py-3">
          {cleanRemediation && (
            <p className="whitespace-pre-wrap text-sm leading-relaxed text-foreground">{cleanRemediation}</p>
          )}
          {cleanDiff && (
            <pre className="custom-scrollbar max-h-80 overflow-auto rounded-md border border-border/70 bg-surface-sunken py-2 font-mono text-xs leading-6" tabIndex={0}>
              <code>
                {cleanDiff.split(/\r?\n/).map((line, index) => (
                  <span key={index} className={cn("block min-w-max whitespace-pre px-3", diffLineClass(line))}>
                    {line}
                  </span>
                ))}
              </code>
            </pre>
          )}
        </div>
      )}
    </div>
  );
}
