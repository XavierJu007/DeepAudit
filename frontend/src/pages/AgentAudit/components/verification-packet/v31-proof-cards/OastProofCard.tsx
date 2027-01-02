import { Radio, ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { ResolvedOastProof } from "../proofExtractors";

export function OastProofCard({ proof }: { proof: ResolvedOastProof }) {
  const { t } = useTranslation();
  const protocols = proof.protocols.length > 0 ? proof.protocols : proof.protocol ? [proof.protocol] : [];
  const isLiveVerified =
    proof.verified === true ||
    (proof.verified !== false && proof.tier === "tier_a_live_verified");

  return (
    <section
      data-v31-oast-proof={proof.protocol ?? "oast"}
      aria-label={t("agent:v31OastProofTitle", "OAST Multi-Protocol Callback")}
      className="space-y-2 rounded-md border border-border bg-card/60 p-3 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Radio aria-hidden="true" className="size-3.5 text-primary" />
          <h4 className="font-semibold text-foreground">
            {t("agent:v31OastProofTitle", "OAST Multi-Protocol Callback")}
          </h4>
          {isLiveVerified && (
            <span
              data-v31-oast-tier="tier_a_live_verified"
              className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-emerald-700 dark:text-emerald-300"
            >
              <ShieldCheck aria-hidden="true" className="size-3" />
              {t("agent:v31OastTierVerified", "tier_a_live_verified")}
            </span>
          )}
        </div>
        <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
          {t("agent:v31OastHitsLabel", "Hits")}:{" "}
          <span className="font-semibold text-foreground">{proof.hitCount}</span>
        </span>
      </div>

      {protocols.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] text-muted-foreground">
            {t("agent:v31OastProtocolLabel", "Protocol")}:
          </span>
          {protocols.map((proto) => (
            <span
              key={proto}
              data-v31-oast-protocol={proto}
              className="rounded border border-primary/35 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase text-primary"
            >
              {proto}
            </span>
          ))}
        </div>
      )}

      <dl className="grid grid-cols-1 gap-x-4 gap-y-1 font-mono text-[11px] sm:grid-cols-2">
        {proof.token && (
          <div className="flex min-w-0 items-baseline gap-1.5">
            <dt className="shrink-0 font-sans text-muted-foreground">
              {t("agent:v31OastTokenLabel", "Token")}:
            </dt>
            <dd className="truncate text-foreground" title={proof.token}>
              {proof.token}
            </dd>
          </div>
        )}
        {proof.peer && (
          <div className="flex min-w-0 items-baseline gap-1.5">
            <dt className="shrink-0 font-sans text-muted-foreground">
              {t("agent:v31OastPeerLabel", "Peer")}:
            </dt>
            <dd className="truncate text-foreground" title={proof.peer}>
              {proof.peer}
            </dd>
          </div>
        )}
      </dl>

      {proof.events.length > 0 && (
        <ol className="space-y-1 border-t border-border/50 pt-2 font-mono text-[11px]">
          {proof.events.slice(0, 6).map((evt, idx) => (
            <li
              key={`${evt.protocol ?? "evt"}-${evt.timestamp ?? idx}-${idx}`}
              className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-muted-foreground"
            >
              <span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-primary" />
              {evt.protocol && (
                <span className="font-semibold uppercase text-foreground">{evt.protocol}</span>
              )}
              {evt.peer && <span className="break-all">{evt.peer}</span>}
              {evt.timestamp && <span className="ml-auto tabular-nums">{evt.timestamp}</span>}
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
