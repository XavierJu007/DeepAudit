import { useTranslation } from "react-i18next";
import { ShieldCheck } from "lucide-react";
import { cn } from "@/shared/utils/utils";
import type { TopologyPreviewProof } from "./proofExtractors";

export interface TopologyProofPanelProps {
  topologyProof: TopologyPreviewProof;
}

export function TopologyProofPanel({ topologyProof }: TopologyProofPanelProps) {
  const { t: translate } = useTranslation();

  return (
    <section
      data-testid="replay-topology-proof-panel"
      aria-label={translate("agent:replayTabTopologyProof", {
        defaultValue: "Microservice Race / Chain",
      })}
      className="space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          {topologyProof.verified !== null && (
            <span
              className={cn(
                "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium",
                topologyProof.verified
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                  : "border-border bg-muted/60 text-muted-foreground",
              )}
            >
              <ShieldCheck aria-hidden="true" className="size-3" />
              {topologyProof.verified
                ? translate("agent:replayProofVerified", { defaultValue: "Verified" })
                : translate("agent:replayProofNotVerified", {
                    defaultValue: "Not verified",
                  })}
            </span>
          )}
          {topologyProof.networkIsolated && (
            <span className="inline-flex items-center gap-1 rounded border border-sky-500/40 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-sky-700 dark:text-sky-300">
              {translate("agent:replayNetworkIsolated", {
                defaultValue: "Network isolated",
              })}
            </span>
          )}
          {topologyProof.scenario && (
            <span className="font-mono text-[11px] text-foreground">
              {translate("agent:replayTopologyScenario", { defaultValue: "Scenario" })}:{" "}
              {topologyProof.scenario}
            </span>
          )}
        </div>
        {topologyProof.elapsedMs !== null && (
          <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
            {translate("agent:replayElapsedMs", {
              ms: topologyProof.elapsedMs,
              defaultValue: `耗时 ${topologyProof.elapsedMs} ms`,
            })}
          </span>
        )}
      </div>

      {topologyProof.servicesStarted.length > 0 && (
        <div className="space-y-1">
          <h4 className="font-mono text-[11px] font-medium text-muted-foreground">
            {translate("agent:replayTopologyServices", {
              defaultValue: "Services started",
            })}
          </h4>
          <div className="flex flex-wrap gap-1.5">
            {topologyProof.servicesStarted.map((svc) => (
              <span
                key={svc}
                className="rounded border border-border/70 bg-surface-sunken px-2 py-0.5 font-mono text-[11px] text-foreground"
              >
                {svc}
              </span>
            ))}
          </div>
        </div>
      )}

      {topologyProof.statusCounts.length > 0 && (
        <div className="space-y-1">
          <h4 className="font-mono text-[11px] font-medium text-muted-foreground">
            {translate("agent:replayTopologyStatusCounts", {
              defaultValue: "Concurrent status counts",
            })}
          </h4>
          <dl className="flex flex-wrap gap-3 border-y border-border/60 py-2 font-mono text-xs">
            {topologyProof.statusCounts.map((entry) => (
              <div key={entry.label} className="inline-flex items-baseline gap-1.5">
                <dt className="text-muted-foreground">{entry.label}:</dt>
                <dd className="font-semibold tabular-nums text-foreground">{entry.value}</dd>
              </div>
            ))}
          </dl>
        </div>
      )}

      {topologyProof.evidenceEntries.length > 0 && (
        <dl className="grid grid-cols-1 gap-x-4 gap-y-1.5 border-y border-border/60 py-2 font-mono text-[11px] sm:grid-cols-2">
          {topologyProof.evidenceEntries.map((entry) => (
            <div key={entry.label} className="flex min-w-0 items-baseline gap-1.5">
              <dt className="shrink-0 text-muted-foreground">{entry.label}:</dt>
              <dd className="break-all text-foreground">{entry.value}</dd>
            </div>
          ))}
        </dl>
      )}

      {topologyProof.error && (
        <p
          role="alert"
          className="border-l-2 border-destructive bg-destructive/5 px-3 py-2 text-xs text-destructive"
        >
          {topologyProof.error}
        </p>
      )}

      <div className="space-y-1.5">
        <h4 className="font-mono text-[11px] font-medium text-muted-foreground">
          {translate("agent:replayTopologyObservations", {
            defaultValue: "Observations",
          })}
        </h4>
        {topologyProof.observations.length > 0 ? (
          <ul className="space-y-1 border border-border/70 bg-surface-sunken px-3 py-2 font-mono text-[11px] text-foreground">
            {topologyProof.observations.map((obs, idx) => (
              <li key={`${obs}-${idx}`} className="flex items-baseline gap-2 break-all">
                <span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-primary" />
                <span>{obs}</span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="border border-dashed border-border/60 px-3 py-3 text-center text-xs text-muted-foreground">
            {translate("agent:replayTopologyNoObservations", {
              defaultValue: "No topology observations recorded.",
            })}
          </p>
        )}
      </div>
    </section>
  );
}
