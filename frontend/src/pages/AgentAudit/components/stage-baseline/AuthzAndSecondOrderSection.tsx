import { useTranslation } from "react-i18next";
import { ChevronDown } from "lucide-react";
import type {
  LiveAuthzProbeSummary,
  SecondOrderBridgesSummary,
} from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";

export function AuthzAndSecondOrderSection({
  liveAuthzProbe,
  expandAuthz,
  setExpandAuthz,
  authzVerdictLabel,
  secondOrderBridges,
  expandSecondOrder,
  setExpandSecondOrder,
}: {
  liveAuthzProbe: LiveAuthzProbeSummary | null | undefined;
  expandAuthz: boolean;
  setExpandAuthz: (updater: (prev: boolean) => boolean) => void;
  authzVerdictLabel: (verdict: string) => { label: string; tone: string; dot: string };
  secondOrderBridges: SecondOrderBridgesSummary | null | undefined;
  expandSecondOrder: boolean;
  setExpandSecondOrder: (updater: (prev: boolean) => boolean) => void;
}) {
  const { t: translate } = useTranslation();
  return (
    <>
      {/* v14 Live Multi-Role Authz Matrix */}
      {liveAuthzProbe && (() => {
        const exposed = Array.isArray(liveAuthzProbe.findings) ? liveAuthzProbe.findings : [];
        const guarded = Array.isArray(liveAuthzProbe.guarded_routes)
          ? liveAuthzProbe.guarded_routes
          : [];
        const probedCount =
          liveAuthzProbe.summary?.routes_probed ?? liveAuthzProbe.routes_probed ?? 0;
        const totalRows = exposed.length + guarded.length;

        return (
          <section
            data-v14-live-authz=""
            aria-label={translate("agent:v14AuthzTitle")}
            className="space-y-3 border-t border-border/50 pt-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-1">
                <h3 className="text-sm font-semibold text-foreground">
                  {translate("agent:v14AuthzTitle")}
                </h3>
                <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                  {translate("agent:v14AuthzProbed", { count: probedCount })}
                </span>
                <span aria-hidden="true" className="text-border-strong">·</span>
                <span
                  className={cn(
                    "font-mono text-[11px] tabular-nums",
                    exposed.length > 0 ? "font-semibold text-severity-critical" : "text-muted-foreground",
                  )}
                >
                  {translate("agent:v14AuthzExposed", { count: exposed.length })}
                </span>
                <span aria-hidden="true" className="text-border-strong">·</span>
                <span className="font-mono text-[11px] tabular-nums text-success">
                  {translate("agent:v14AuthzGuarded", { count: guarded.length })}
                </span>
                <span aria-hidden="true" className="text-border-strong">·</span>
                <span className="text-[11px] text-muted-foreground">
                  {liveAuthzProbe.mutations_allowed
                    ? translate("agent:v14AuthzMutationsAllowed")
                    : translate("agent:v14AuthzReadOnly")}
                </span>
              </div>
              {totalRows > 0 && (
                <button
                  type="button"
                  aria-expanded={expandAuthz}
                  onClick={() => setExpandAuthz((prev) => !prev)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
                >
                  <span>
                    {expandAuthz
                      ? translate("agent:v14CollapseDetails")
                      : translate("agent:v14ExpandDetails", { count: totalRows })}
                  </span>
                  <ChevronDown
                    className={cn("size-3.5 transition-transform", expandAuthz && "rotate-180")}
                  />
                </button>
              )}
            </div>

            {exposed.length === 0 && !expandAuthz && (
              <p className="text-xs text-muted-foreground">{translate("agent:v14AuthzNoExposed")}</p>
            )}

            {(exposed.length > 0 || expandAuthz) && (
              <ul className="divide-y divide-border/40 border-y border-border/60 text-xs">
                {(expandAuthz ? [...exposed, ...guarded] : exposed.slice(0, 6)).map((row, idx) => {
                  const meta = authzVerdictLabel(row.verdict);
                  return (
                    <li
                      key={`${row.verdict}-${row.method || "ANY"}-${row.probed_path || row.path || idx}-${idx}`}
                      className="space-y-0.5 py-2"
                    >
                      <div className="flex flex-wrap items-baseline justify-between gap-2">
                        <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-0.5">
                          <span className={cn("inline-flex shrink-0 items-center gap-1.5 font-medium", meta.tone)}>
                            <span aria-hidden="true" className={cn("size-1.5 rounded-full", meta.dot)} />
                            {meta.label}
                          </span>
                          <span className="break-all font-mono font-semibold text-foreground">
                            {[row.method?.toUpperCase(), row.probed_path || row.path].filter(Boolean).join(" ")}
                          </span>
                        </div>
                        {row.file_path && (
                          <span className="break-all font-mono text-[11px] text-muted-foreground">
                            {row.line_start ? `${row.file_path}:${row.line_start}` : row.file_path}
                          </span>
                        )}
                      </div>
                      {row.reason && (
                        <p className="pl-3 text-[11px] text-muted-foreground">{row.reason}</p>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        );
      })()}

      {/* v14 2nd-Order Storage Bridges */}
      {secondOrderBridges && (() => {
        const chains = Array.isArray(secondOrderBridges.second_order_chains)
          ? secondOrderBridges.second_order_chains
          : [];
        const serverOnly = Array.isArray(secondOrderBridges.server_only_storage_facts)
          ? secondOrderBridges.server_only_storage_facts
          : [];
        const total = chains.length + serverOnly.length;

        return (
          <section
            data-v14-second-order=""
            aria-label={translate("agent:v14SecondOrderTitle")}
            className="space-y-3 border-t border-border/50 pt-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-1">
                <h3 className="text-sm font-semibold text-foreground">
                  {translate("agent:v14SecondOrderTitle")}
                </h3>
                <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                  {translate("agent:v14SecondOrderCounts", {
                    chains: chains.length,
                    facts: serverOnly.length,
                  })}
                </span>
              </div>
              {total > 0 && (
                <button
                  type="button"
                  aria-expanded={expandSecondOrder}
                  onClick={() => setExpandSecondOrder((prev) => !prev)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
                >
                  <span>
                    {expandSecondOrder
                      ? translate("agent:v14CollapseDetails")
                      : translate("agent:v14ExpandDetails", { count: total })}
                  </span>
                  <ChevronDown
                    className={cn("size-3.5 transition-transform", expandSecondOrder && "rotate-180")}
                  />
                </button>
              )}
            </div>

            {expandSecondOrder && (
              <div className="grid grid-cols-1 gap-4 border-y border-border/60 py-3 text-xs lg:grid-cols-2">
                <div className="min-w-0 space-y-2">
                  <h4 className="text-[11px] font-semibold text-severity-high">
                    {translate("agent:v14SecondOrderChainsHeading")} ({chains.length})
                  </h4>
                  <ul className="divide-y divide-border/40">
                    {chains.map((chain, idx) => (
                      <li key={chain.chain_id || `${chain.target_name || "chain"}-${idx}`} className="space-y-0.5 py-1.5">
                        <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                          <span className="font-mono font-semibold text-foreground">
                            {chain.target_name || "—"}
                          </span>
                          {chain.read_sink?.sink_kind && (
                            <span className="font-mono text-[11px] text-severity-high">
                              → {chain.read_sink.sink_kind}
                            </span>
                          )}
                          {chain.read_sink?.cwe_id && (
                            <span className="font-mono text-[11px] text-muted-foreground">
                              {chain.read_sink.cwe_id}
                            </span>
                          )}
                        </div>
                        <p className="break-all font-mono text-[11px] text-muted-foreground">
                          {chain.write_site?.file_path}:{chain.write_site?.line_start ?? 0} →{" "}
                          {chain.read_sink?.file_path}:{chain.read_sink?.line_start ?? 0}
                        </p>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="min-w-0 space-y-2 lg:border-l lg:border-border/50 lg:pl-4">
                  <h4 className="text-[11px] font-semibold text-success">
                    {translate("agent:v14SecondOrderServerOnlyHeading")} ({serverOnly.length})
                  </h4>
                  <ul className="divide-y divide-border/40">
                    {serverOnly.map((fact, idx) => (
                      <li key={`${fact.target_name || "fact"}-${idx}`} className="space-y-0.5 py-1.5">
                        <span className="font-mono font-medium text-foreground">
                          {fact.target_name || "—"}
                        </span>
                        {fact.reason && (
                          <p className="text-[11px] text-muted-foreground">{fact.reason}</p>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            )}
          </section>
        );
      })()}
    </>
  );
}
