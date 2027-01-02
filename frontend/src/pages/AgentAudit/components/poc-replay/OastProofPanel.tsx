import { useTranslation } from "react-i18next";
import { ShieldCheck } from "lucide-react";
import { cn } from "@/shared/utils/utils";
import type { OastPreviewProof } from "./proofExtractors";

export interface OastProofPanelProps {
  oastProof: OastPreviewProof;
}

export function OastProofPanel({ oastProof }: OastProofPanelProps) {
  const { t: translate } = useTranslation();

  return (
    <section
      data-testid="replay-oast-proof-panel"
      aria-label={translate("agent:replayTabOastProof", {
        defaultValue: "OAST Multi-Protocol",
      })}
      className="space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          {oastProof.verified !== null && (
            <span
              className={cn(
                "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium",
                oastProof.verified
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                  : "border-border bg-muted/60 text-muted-foreground",
              )}
            >
              <ShieldCheck aria-hidden="true" className="size-3" />
              {oastProof.verified
                ? translate("agent:replayProofVerified", { defaultValue: "Verified" })
                : translate("agent:replayProofNotVerified", {
                    defaultValue: "Not verified",
                  })}
            </span>
          )}
          {oastProof.networkIsolated && (
            <span
              data-testid="oast-network-isolated-badge"
              className="inline-flex items-center gap-1 rounded border border-sky-500/40 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-sky-700 dark:text-sky-300"
            >
              {translate("agent:replayNetworkIsolated", {
                defaultValue: "Network isolated",
              })}
            </span>
          )}
          {oastProof.vulnKind && (
            <span className="font-mono text-[11px] text-muted-foreground">
              {oastProof.vulnKind}
            </span>
          )}
        </div>
        {oastProof.elapsedMs !== null && (
          <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
            {translate("agent:replayElapsedMs", {
              ms: oastProof.elapsedMs,
              defaultValue: `耗时 ${oastProof.elapsedMs} ms`,
            })}
          </span>
        )}
      </div>

      <dl className="grid grid-cols-1 gap-x-4 gap-y-2 border-y border-border/60 py-2.5 font-mono text-xs sm:grid-cols-3">
        <div>
          <dt className="font-sans text-[11px] text-muted-foreground">
            {translate("agent:replayOastToken", { defaultValue: "Token" })}
          </dt>
          <dd className="break-all text-foreground">{oastProof.token ?? "—"}</dd>
        </div>
        <div>
          <dt className="font-sans text-[11px] text-muted-foreground">
            {translate("agent:replayOastHits", { defaultValue: "Hits" })}
          </dt>
          <dd className="tabular-nums text-foreground">{oastProof.hitCount}</dd>
        </div>
        <div>
          <dt className="font-sans text-[11px] text-muted-foreground">
            {translate("agent:replayOastProtocols", { defaultValue: "Protocols" })}
          </dt>
          <dd className="flex flex-wrap gap-1 pt-0.5">
            {oastProof.protocols.length > 0 ? (
              oastProof.protocols.map((proto) => (
                <span
                  key={proto}
                  data-oast-protocol={proto}
                  className="rounded border border-primary/35 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase text-primary"
                >
                  {proto}
                </span>
              ))
            ) : (
              <span className="text-muted-foreground">—</span>
            )}
          </dd>
        </div>
      </dl>

      {oastProof.error && (
        <p
          role="alert"
          className="border-l-2 border-destructive bg-destructive/5 px-3 py-2 text-xs text-destructive"
        >
          {oastProof.error}
        </p>
      )}

      <div className="space-y-1.5">
        <h4 className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
          {translate("agent:replayOastTimeline", { defaultValue: "Callback hit timeline" })}
        </h4>
        {oastProof.events.length > 0 ? (
          <ol className="divide-y divide-border/50 border border-border/70 bg-surface-sunken px-3 py-1 font-mono text-[11px]">
            {oastProof.events.map((evt, idx) => (
              <li
                key={`${evt.protocol ?? "evt"}-${evt.timestamp ?? idx}-${idx}`}
                className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 py-1.5"
              >
                <span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-primary" />
                {evt.protocol && (
                  <span className="font-semibold uppercase text-foreground">{evt.protocol}</span>
                )}
                {evt.peer && <span className="break-all text-foreground/85">{evt.peer}</span>}
                {evt.detail && (
                  <span className="break-all text-muted-foreground">{evt.detail}</span>
                )}
                {evt.timestamp && (
                  <span className="ml-auto tabular-nums text-muted-foreground">
                    {evt.timestamp}
                  </span>
                )}
              </li>
            ))}
          </ol>
        ) : (
          <p className="border border-dashed border-border/60 px-3 py-3 text-center text-xs text-muted-foreground">
            {translate("agent:replayOastNoEvents", {
              defaultValue: "No callback events recorded.",
            })}
          </p>
        )}
      </div>
    </section>
  );
}
