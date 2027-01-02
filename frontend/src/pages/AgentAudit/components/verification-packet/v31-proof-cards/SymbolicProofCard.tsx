import { Activity, Binary, ShieldAlert, ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";
import { cn } from "@/shared/utils/utils";
import type { ResolvedSymbolicProof } from "../proofExtractors";

export function SymbolicProofCard({ proof }: { proof: ResolvedSymbolicProof }) {
  const { t } = useTranslation();
  const isBypass = proof.status === "sat_bypass_proven";
  const isGuarded = proof.status === "unsat_guarded";

  const statusLabel = isBypass
    ? t("agent:v31SymbolicStatusSat", "sat_bypass_proven")
    : isGuarded
      ? t("agent:v31SymbolicStatusUnsat", "unsat_guarded")
      : t("agent:v31SymbolicStatusUnknown", "unknown");

  const solverLabel =
    proof.solver === "z3"
      ? t("agent:v31SymbolicSolverZ3", "Z3")
      : proof.solver === "python_fallback"
        ? t("agent:v31SymbolicSolverFallback", "Python Fallback")
        : proof.solver;

  return (
    <section
      data-v31-symbolic-proof={proof.status}
      aria-label={t("agent:v31SymbolicProofTitle", "Symbolic Guard Proof")}
      className="space-y-2 rounded-md border border-border bg-card/60 p-3 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Binary aria-hidden="true" className="size-3.5 text-primary" />
          <h4 className="font-semibold text-foreground">
            {t("agent:v31SymbolicProofTitle", "Symbolic Guard Proof")}
          </h4>
          <span
            data-v31-symbolic-status={proof.status}
            className={cn(
              "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium",
              isBypass
                ? "border-rose-500/45 bg-rose-500/10 text-rose-700 dark:text-rose-300"
                : isGuarded
                  ? "border-emerald-500/45 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                  : "border-border bg-muted/60 text-muted-foreground",
            )}
          >
            {isBypass ? (
              <ShieldAlert aria-hidden="true" className="size-3" />
            ) : isGuarded ? (
              <ShieldCheck aria-hidden="true" className="size-3" />
            ) : (
              <Activity aria-hidden="true" className="size-3" />
            )}
            {statusLabel}
          </span>
        </div>
        {solverLabel && (
          <span
            data-v31-symbolic-solver={proof.solver ?? "unknown"}
            className="font-mono text-[11px] text-muted-foreground"
          >
            {t("agent:v31SymbolicSolverLabel", "Solver")}:{" "}
            <span className="text-foreground">{solverLabel}</span>
          </span>
        )}
      </div>

      {proof.witnessInput && (
        <div className="space-y-1">
          <p className="text-[11px] text-muted-foreground">
            {t("agent:v31SymbolicWitnessLabel", "Witness Input")}
          </p>
          <pre className="max-h-28 overflow-auto whitespace-pre-wrap break-all rounded border border-border/70 bg-surface-sunken px-2.5 py-1.5 font-mono text-[11px] text-foreground">
            {proof.witnessInput}
          </pre>
        </div>
      )}

      {proof.unsatCore.length > 0 && (
        <div className="space-y-1">
          <p className="text-[11px] text-muted-foreground">
            {t("agent:v31SymbolicUnsatCoreLabel", "Unsat Core")}
          </p>
          <ul className="space-y-0.5 rounded border border-border/70 bg-surface-sunken px-2.5 py-1.5 font-mono text-[11px] text-foreground">
            {proof.unsatCore.slice(0, 8).map((constraint, idx) => (
              <li key={`${constraint}-${idx}`} className="break-all">
                {constraint}
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
