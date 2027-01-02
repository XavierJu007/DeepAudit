import type { PatchVerificationRun } from "@/shared/api/researchWorkbench";
import type { OutcomeStyleMap, ProofStep } from "./types";

export const OUTCOME_STYLE: OutcomeStyleMap = {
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

export function buildDualProofSteps(run: PatchVerificationRun): ProofStep[] {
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
  if (
    run.outcome === "VERIFIED_FIX" ||
    (run.poc_after_outcome === "AFTER_BLOCKED" && run.outcome !== "REGRESSION_DETECTED")
  ) {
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

export function formatRunDuration(ms: number | null): string | null {
  if (ms == null || !Number.isFinite(ms)) return null;
  if (ms >= 1000) return `${(ms / 1000).toFixed(1)}s`;
  return `${ms}ms`;
}

export function hasVerificationLogs(run: PatchVerificationRun): boolean {
  return Boolean(
    run.stdout_excerpt ||
      run.stderr_excerpt ||
      run.poc_before_excerpt ||
      run.poc_after_excerpt,
  );
}
