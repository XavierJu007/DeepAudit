import { Lock, Network, ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";
import { cn } from "@/shared/utils/utils";
import type { ResolvedMicroserviceTopologyProof } from "./v32ProofExtractors";

export function MicroserviceTopologyProofCard({
  proof,
}: {
  proof: ResolvedMicroserviceTopologyProof;
}) {
  const { t } = useTranslation();
  const isLiveTier = proof.tier === "tier_a_live_verified";
  const isVerified = proof.verified === true || (proof.verified !== false && isLiveTier);

  return (
    <section
      data-v32-topology-proof={proof.scenario ?? "topology"}
      aria-label={t("agent:v32TopologyProofTitle", "Microservice Topology Proof")}
      className="space-y-2 rounded-md border border-border bg-card/60 p-3 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Network aria-hidden="true" className="size-3.5 text-primary" />
          <h4 className="font-semibold text-foreground">
            {t("agent:v32TopologyProofTitle", "Microservice Topology Proof")}
          </h4>
          {(isVerified || proof.verified === false) && (
            <span
              data-v32-topology-verified={isVerified ? "true" : "false"}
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
          {proof.networkIsolated === true && (
            <span
              data-v32-topology-isolated="true"
              className="inline-flex items-center gap-1 rounded border border-sky-500/40 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-sky-700 dark:text-sky-300"
            >
              <Lock aria-hidden="true" className="size-3" />
              {t("agent:replayNetworkIsolated", "Network isolated")}
            </span>
          )}
        </div>
        {proof.scenario && (
          <span className="break-all font-mono text-[11px] text-muted-foreground">
            {t("agent:replayTopologyScenario", "Scenario")}:{" "}
            <span className="text-foreground">{proof.scenario}</span>
          </span>
        )}
      </div>

      {proof.servicesStarted.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] text-muted-foreground">
            {t("agent:replayTopologyServices", "Services started")}:
          </span>
          {proof.servicesStarted.map((svc) => (
            <span
              key={svc}
              data-v32-topology-service={svc}
              className="rounded border border-border/70 bg-surface-sunken px-1.5 py-0.5 font-mono text-[10px] font-medium text-foreground"
            >
              {svc}
            </span>
          ))}
        </div>
      )}

      {proof.evidence.length > 0 && (
        <div className="space-y-1">
          <p className="text-[11px] text-muted-foreground">
            {t("agent:v32TopologyEvidenceLabel", "Evidence")}
          </p>
          <dl className="grid grid-cols-1 gap-x-4 gap-y-1 rounded border border-border/70 bg-surface-sunken px-2.5 py-1.5 font-mono text-[11px] sm:grid-cols-2">
            {proof.evidence.map((entry) => (
              <div key={entry.key} className="flex min-w-0 items-baseline gap-1.5">
                <dt className="shrink-0 text-muted-foreground">{entry.key}:</dt>
                <dd className="break-all tabular-nums text-foreground">{entry.value}</dd>
              </div>
            ))}
          </dl>
        </div>
      )}

      {proof.observations.length > 0 && (
        <div className="space-y-1 border-t border-border/50 pt-2">
          <p className="text-[11px] text-muted-foreground">
            {t("agent:replayTopologyObservations", "Observations")}
          </p>
          <ul className="space-y-1 font-mono text-[11px]">
            {proof.observations.slice(0, 8).map((obs, idx) => (
              <li
                key={`${obs}-${idx}`}
                className="flex items-baseline gap-2 break-all text-foreground"
              >
                <span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-primary" />
                <span>{obs}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
